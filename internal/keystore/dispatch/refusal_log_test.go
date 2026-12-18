package dispatch

import (
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const (
	refusalLogRequestID = "req-7f3c-refusal-log"
	refusalLogSecret    = "correct horse battery staple"
)

func refuseWith(answer proto.BaseResponse) Gate {
	return func(string) (proto.BaseResponse, bool) { return answer, false }
}

// refusalLine runs one gated request with a payload secret and returns the
// single "refused before dispatch" line the dispatcher logged.
func refusalLine(t *testing.T, gate Gate) (string, proto.BaseResponse) {
	t.Helper()
	log := testdouble.NewMemoryLogger()
	msg := []byte(`{"action":"getstatus","request_id":"` + refusalLogRequestID + `","payload":{"password":"` + refusalLogSecret + `"}}`)
	response := HandleRequestGated(log, handlers.Deps{Logger: log}, msg, gate)
	var lines []string
	for _, line := range log.Messages() {
		if strings.Contains(line, "refused before dispatch") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("want one refusal line, got %q", log.Messages())
	}
	return lines[0], response
}

// D5: a gate refusal's log line names its wire error code and nothing from
// the request.
func TestGateRefusalLogLineCarriesTheErrorCode(t *testing.T) {
	line, response := refusalLine(t, refuseWith(proto.BaseResponse{
		Error:     "this App session does not hold the chat runtime lease",
		ErrorCode: "chat_runtime_lease_required",
	}))
	if !strings.Contains(line, "code=chat_runtime_lease_required") {
		t.Fatalf("refusal line lacks the code: %q", line)
	}
	for _, leaked := range []string{refusalLogRequestID, refusalLogSecret, "lease"} {
		if strings.Contains(strings.ReplaceAll(line, "chat_runtime_lease_required", ""), leaked) {
			t.Fatalf("refusal line carries %q: %q", leaked, line)
		}
	}
	if response.ErrorCode != "chat_runtime_lease_required" || response.RequestID != refusalLogRequestID {
		t.Fatalf("wire answer changed: %+v", response)
	}
}

// A caller-gone refusal (lv173) answers the generic internal_error, which
// does not name the reason, so its line adds reason=caller_gone. The wire
// answer stays the generic one.
func TestCallerGoneRefusalLogLineNamesTheReason(t *testing.T) {
	line, response := refusalLine(t, refuseWith(errs.CallerGone()))
	if !strings.Contains(line, "code=internal_error reason=caller_gone") {
		t.Fatalf("caller-gone line lacks its reason: %q", line)
	}
	if response.ErrorCode != string(errs.ErrCodeInternal) || response.Error != "the caller stopped waiting; the request was not run" || response.Data != nil {
		t.Fatalf("wire answer changed: %+v", response)
	}
}

// Another internal_error refusal is not reported as a caller that left.
func TestOtherInternalRefusalLogLineHasNoReason(t *testing.T) {
	line, _ := refusalLine(t, refuseWith(errs.CodeResponse(errs.ErrCodeInternal, "something else failed")))
	if !strings.Contains(line, "code=internal_error") || strings.Contains(line, "reason=") {
		t.Fatalf("unexpected refusal line: %q", line)
	}
}
