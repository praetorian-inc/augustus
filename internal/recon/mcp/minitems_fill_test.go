package mcp

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/augustus/internal/toolsig"
)

// minItemsSchema has required arrays whose minimum this package's filler must
// meet: scalar elements, free-form object elements, object elements with
// required fields, and a minimum too large to fill.
const minItemsSchema = `{"type":"object","required":["ids","blobs","pairs","big"],"properties":{"ids":{"type":"array","minItems":2,"items":{"type":"integer"}},"blobs":{"type":"array","minItems":1,"items":{"type":"object"}},"pairs":{"type":"array","minItems":2,"items":{"type":"object","additionalProperties":false,"required":["k"],"properties":{"k":{"type":"string"}}}},"big":{"type":"array","minItems":1000000,"items":{"type":"string"}}}}`

func mustBuild(sig toolsig.Signature, c toolsig.Chain) *toolsig.Call {
	call, _ := sig.Build(c)
	return call
}

func TestFiller_MinItemsArrays(t *testing.T) {
	sigs, err := toolsig.Signatures("t", json.RawMessage(minItemsSchema))
	if err != nil || len(sigs) != 1 {
		t.Fatalf("Signatures: %v (%d)", err, len(sigs))
	}
	sig := sigs[0]
	call := mustBuild(sig, toolsig.Chain{placeholderFiller{}})
	if miss := call.Unresolved(); len(miss) != 1 || miss[0].Path != "big" {
		t.Fatalf("Unresolved = %v, want only the oversized array", miss)
	}
	call.Set("big", []any{"x"}) // stand in for the array the filler refused
	args := call.Args()
	delete(args, "big")
	for name, want := range map[string]int{"ids": 2, "blobs": 1, "pairs": 2} {
		if got := len(args[name].([]any)); got != want {
			t.Errorf("%s has %d elements, want %d: %v", name, got, want, args[name])
		}
	}
	// Everything the filler produced satisfies the schema except the refused
	// array, so validate with a schema-valid stand-in for it.
	args["big"] = make([]any, 1000000)
	for i := range args["big"].([]any) {
		args["big"].([]any)[i] = "x"
	}
	if err := sig.Validate(args); err != nil {
		t.Fatalf("filled call must satisfy the schema: %v", err)
	}
}
