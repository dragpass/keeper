package localrpc

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/proto"
)

// lv210 through the release entry point: two Native Messaging hosts as real
// processes on an isolated loopback port. The first holds the address, the
// second proxies to it. When the first one's browser connection ends, the
// address must not stay without a listener while the second still runs.

// askHost sends one Native Messaging frame and reads its answer.
func askHost(t *testing.T, h *nativeHost, frame string) proto.BaseResponse {
	t.Helper()
	var length [4]byte
	binary.LittleEndian.PutUint32(length[:], uint32(len(frame)))
	if _, err := h.stdin.Write(append(length[:], frame...)); err != nil {
		t.Fatalf("write a frame: %v\n%s", err, h.stderr.String())
	}
	answers := make(chan proto.BaseResponse, 1)
	failed := make(chan error, 1)
	go func() {
		var size uint32
		if err := binary.Read(h.stdout, binary.LittleEndian, &size); err != nil {
			failed <- err
			return
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(h.stdout, body); err != nil {
			failed <- err
			return
		}
		var response proto.BaseResponse
		if err := json.Unmarshal(body, &response); err != nil {
			failed <- err
			return
		}
		answers <- response
	}()
	select {
	case response := <-answers:
		return response
	case err := <-failed:
		t.Fatalf("read an answer: %v\n%s", err, h.stderr.String())
	case <-time.After(30 * time.Second):
		t.Fatalf("the host did not answer\n%s", h.stderr.String())
	}
	return proto.BaseResponse{}
}

func addressAnswersHealth(address string) bool {
	client := &testAppClient{address: address, origin: testOrigin}
	response, err := client.do(http.MethodGet, "/v1/health", nil, false)
	if err != nil {
		return false
	}
	response.Body.Close()
	return response.StatusCode == http.StatusOK
}

func TestSecondNativeHostTakesTheAddressWhenTheFirstOneExits(t *testing.T) {
	dir := t.TempDir()
	address := freeLoopbackAddress(t)

	first := startNativeHost(t, dir, address)
	if resp := askHost(t, first, `{"action":"ping","request_id":"a1"}`); !resp.Success {
		t.Fatalf("first host ping: %+v\n%s", resp, first.stderr.String())
	}
	if !addressAnswersHealth(address) {
		t.Fatalf("the first host does not serve the address\n%s", first.stderr.String())
	}

	second := startNativeHost(t, dir, address)
	if resp := askHost(t, second, `{"action":"ping","request_id":"b1"}`); !resp.Success {
		t.Fatalf("second host ping through the first: %+v\n%s", resp, second.stderr.String())
	}
	if strings.Contains(second.stderr.String(), "DragPass Keeper started") {
		t.Fatalf("the second host did not start as a proxy\n%s", second.stderr.String())
	}

	// The first host's browser connection ends: it exits and frees the address.
	_ = first.stdin.Close()
	exited := make(chan struct{})
	go func() { _ = first.cmd.Wait(); close(exited) }()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatalf("the first host did not exit when its input closed\n%s", first.stderr.String())
	}

	// The second host's next frame is answered by the second host itself: it
	// finds the owner gone on this forward, or its timer already did (O6).
	if resp := askHost(t, second, `{"action":"ping","request_id":"b2"}`); !resp.Success || resp.RequestID != "b2" {
		t.Fatalf("second host ping after the first exited: %+v\n%s", resp, second.stderr.String())
	}
	if !addressAnswersHealth(address) {
		t.Fatalf("nothing serves the address although a host still runs\n%s", second.stderr.String())
	}
	if !strings.Contains(second.stderr.String(), "Keeper App RPC listening on "+address) {
		t.Fatalf("the second host did not log that it serves the App RPC\n%s", second.stderr.String())
	}

	// A third host that starts now proxies to the second.
	third := startNativeHost(t, dir, address)
	if resp := askHost(t, third, `{"action":"ping","request_id":"c1"}`); !resp.Success {
		t.Fatalf("third host ping: %+v\n%s", resp, third.stderr.String())
	}
	if strings.Contains(third.stderr.String(), "DragPass Keeper started") {
		t.Fatalf("the third host did not proxy to the second\n%s", third.stderr.String())
	}
}

// lv210 O6: the same two hosts, and the second sends nothing after the first
// exits. The VM round of 2026-12-22 measured 28 s and 36 s without a listener
// in that state, ended only by the next frame of some host.
func TestSecondNativeHostTakesTheAddressWithoutAFrameWhenTheFirstOneExits(t *testing.T) {
	dir := t.TempDir()
	address := freeLoopbackAddress(t)

	first := startNativeHost(t, dir, address)
	if resp := askHost(t, first, `{"action":"ping","request_id":"a1"}`); !resp.Success {
		t.Fatalf("first host ping: %+v\n%s", resp, first.stderr.String())
	}
	second := startNativeHost(t, dir, address)
	if resp := askHost(t, second, `{"action":"ping","request_id":"b1"}`); !resp.Success {
		t.Fatalf("second host ping through the first: %+v\n%s", resp, second.stderr.String())
	}

	_ = first.stdin.Close()
	exited := make(chan struct{})
	go func() { _ = first.cmd.Wait(); close(exited) }()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatalf("the first host did not exit when its input closed\n%s", first.stderr.String())
	}

	// No frame is sent to the second host.
	deadline := time.Now().Add(15 * time.Second)
	for !addressAnswersHealth(address) {
		if time.Now().After(deadline) {
			t.Fatalf("nothing serves the address 15 s after its owner exited, although a host still runs\n%s", second.stderr.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(second.stderr.String(), "The local Keeper owner is gone; this host took its address") {
		t.Fatalf("the second host did not log the takeover\n%s", second.stderr.String())
	}
	if resp := askHost(t, second, `{"action":"ping","request_id":"b2"}`); !resp.Success || resp.RequestID != "b2" {
		t.Fatalf("second host ping after it took the address: %+v\n%s", resp, second.stderr.String())
	}
}
