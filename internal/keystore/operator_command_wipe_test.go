package keystore

import (
	"bytes"
	"context"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// typedRequest has a typed secret, as proto.AccountCommandRequest has, and
// keeps hold of its bytes for the test.
type typedRequest struct {
	Password []byte `json:"password_b64"`
}

var wipedRequests [][]byte

func (r *typedRequest) Wipe() {
	clear(r.Password)
	wipedRequests = append(wipedRequests, r.Password)
}

// A message refused before its handler runs has a typed password in it too.
func TestACommandMessageIsWipedOnEveryReturn(t *testing.T) {
	for name, c := range map[string]struct {
		ctx     context.Context
		message string
		handled bool
	}{
		"trailing data":    {context.Background(), `{"password_b64":"c2VjcmV0"} {}`, false},
		"an unknown field": {context.Background(), `{"password_b64":"c2VjcmV0","x":1}`, false},
		"the caller left":  {leftContext(), `{"password_b64":"c2VjcmV0"}`, false},
		"handled":          {context.Background(), `{"password_b64":"c2VjcmV0"}`, true},
	} {
		wipedRequests = nil
		handled := false
		runCommand(newLeftApp(t).app, c.ctx, []byte(c.message), func(_ handlers.Deps, request typedRequest) proto.BaseResponse {
			handled = true
			if string(request.Password) != "secret" {
				t.Errorf("%s: the handler got a wiped password", name)
			}
			return proto.BaseResponse{Success: true}
		})
		if handled != c.handled {
			t.Errorf("%s: handled = %v", name, handled)
		}
		if len(wipedRequests) != 1 || len(wipedRequests[0]) != len("secret") || !bytes.Equal(wipedRequests[0], make([]byte, len("secret"))) {
			t.Errorf("%s: the password was not wiped", name)
		}
	}

	request := proto.AccountCommandRequest{Password: []byte("secret")}
	request.Wipe()
	if !bytes.Equal(request.Password, make([]byte, len("secret"))) {
		t.Error("AccountCommandRequest.Wipe leaves the password")
	}
}
