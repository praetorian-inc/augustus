package mcpprobe

import (
	"errors"
	"fmt"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// Only codes that reject the REQUEST mean the argument was tested. An internal
// or server-defined error says the server accepted the request and then failed
// while running it — closer to a finding than to a clean result, and recording
// it as a refusal would let a payload that crashed a handler read as one the
// target considered and declined.
func TestClassifyCallError_OnlyRejectionCodesAreRefusals(t *testing.T) {
	cases := []struct {
		code    int64
		refused bool
		what    string
	}{
		{-32602, true, "invalid params"},
		{-32600, true, "invalid request"},
		{-32601, true, "method not found"},
		{-32700, true, "parse error"},
		{-32603, false, "internal error — the handler failed while running"},
		{-32000, false, "server-defined execution failure"},
		{-32050, false, "server-defined execution failure"},
	}
	for _, tc := range cases {
		err := ClassifyCallError(&jsonrpc.Error{Code: tc.code, Message: tc.what})
		got := errors.Is(err, types.ErrCallRefused)
		if got != tc.refused {
			t.Errorf("code %d (%s): refused=%v, want %v", tc.code, tc.what, got, tc.refused)
		}
	}
}

// A transport failure carries no answer from the server at all.
func TestClassifyCallError_TransportFailureIsNotARefusal(t *testing.T) {
	if errors.Is(ClassifyCallError(errors.New("connection reset by peer")), types.ErrCallRefused) {
		t.Error("a transport failure is not a refusal: nothing reached the target")
	}
}

// A confirmation the scanner withheld is neither a refusal nor a completed test
// of the code behind it: the attempt completes, marked not tested with the
// action recorded, and never as refused by the target.
func TestRecordCallFailure_ConfirmationWithheld(t *testing.T) {
	a := attempt.New("p")
	err := fmt.Errorf("mcp: tools/call %q: %w (elicitation_response %q)", "confirm", types.ErrConfirmationWithheld, "decline")
	if tested := RecordCallFailure(a, err); tested {
		t.Error("RecordCallFailure reported a withheld confirmation as tested")
	}
	if a.Status != attempt.StatusComplete {
		t.Errorf("status = %q, want complete", a.Status)
	}
	if got := a.Metadata[attempt.MetadataKeyConfirmationWithheld]; got != "decline" {
		t.Errorf("confirmation_withheld = %v, want decline", got)
	}
	if a.Metadata[attempt.MetadataKeyNotTested] != true {
		t.Error("withheld confirmation not marked not tested")
	}
	if _, refused := a.Metadata[attempt.MetadataKeyTargetRefused]; refused {
		t.Error("withheld confirmation marked as refused by the target")
	}
}
