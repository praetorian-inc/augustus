package toolsig

import (
	"encoding/json"
	"testing"
)

// placeholder fills every required parameter with a type-shaped value, the way
// the scanner's fillers do.
type placeholder struct{}

func (placeholder) Name() string { return "placeholder" }
func (placeholder) Value(p Param) (any, bool) {
	if !p.Required {
		return nil, false
	}
	return shaped(p)
}

func shaped(p Param) (any, bool) {
	switch p.Type {
	case "array":
		arr, ok := PlaceholderArray(p, func(t string) any { v, _ := shaped(Param{Type: t}); return v })
		return arr, ok
	case "object":
		return map[string]any{}, true
	case "integer", "number":
		return 1, true
	case "boolean":
		return true, true
	default:
		return "test", true
	}
}

func sigsOf(t *testing.T, schema string) []Signature {
	t.Helper()
	sigs, err := Signatures("t", json.RawMessage(schema))
	if err != nil || len(sigs) == 0 {
		t.Fatalf("Signatures: %v (%d)", err, len(sigs))
	}
	return sigs
}

// buildValid fills a call, applies set, and requires it to satisfy the schema.
func buildValid(t *testing.T, sig Signature, set map[Path]any) map[string]any {
	t.Helper()
	call, _ := sig.Build(Chain{placeholder{}})
	for p, v := range set {
		call.Set(p, v)
	}
	if err := call.Validate(); err != nil {
		t.Fatalf("filled call must satisfy the schema: %v\nargs: %v", err, call.Args())
	}
	return call.Args()
}

// anyOfElements mirrors a real target: a required array, minItems 1, whose
// elements are an anyOf of object shapes.
const anyOfElements = `{
  "type": "object",
  "required": ["rules"],
  "properties": {
    "rules": {
      "type": "array",
      "minItems": 1,
      "items": {"anyOf": [
        {"type": "object", "additionalProperties": false, "required": ["catalog_asset_id"],
         "properties": {"catalog_asset_id": {"type": "string"}, "field": {"type": "string"}}},
        {"type": "object", "additionalProperties": false, "required": ["group"],
         "properties": {"group": {"type": "string"}}}
      ]}
    }
  }
}`

func TestArrayOfAnyOfObjects(t *testing.T) {
	sigs := sigsOf(t, anyOfElements)
	found := false
	for _, sig := range sigs {
		p, ok := sig.Param("rules[0].catalog_asset_id")
		if !ok {
			continue
		}
		found = true
		if p.Origin != OriginBranch {
			t.Errorf("a field of one anyOf element shape is branch-specific, got origin %v", p.Origin)
		}
		buildValid(t, sig, map[Path]any{"rules[0].catalog_asset_id": "PAYLOAD"})
	}
	if !found {
		t.Fatal("element field of an anyOf array was not discovered")
	}
}

// The real target nests the array inside an anyOf branch of its parent, which
// enumeration does not descend into; the flattener's fallback must still give
// the element a concrete shape.
func TestArrayOfAnyOfObjects_InsideBranch(t *testing.T) {
	schema := `{
	  "type": "object",
	  "required": ["filter"],
	  "properties": {
	    "filter": {"anyOf": [
	      {"type": "object", "required": ["rules"], "properties": {"rules": ` + `{
	        "type": "array", "minItems": 1,
	        "items": {"anyOf": [
	          {"type": "object", "additionalProperties": false, "required": ["id"], "properties": {"id": {"type": "string"}}},
	          {"type": "object", "additionalProperties": false, "required": ["group"], "properties": {"group": {"type": "string"}}}
	        ]}}}},
	      {"type": "null"}
	    ]}
	  }
	}`
	for _, sig := range sigsOf(t, schema) {
		if _, ok := sig.Param("filter.rules[0].id"); ok {
			buildValid(t, sig, map[Path]any{"filter.rules[0].id": "PAYLOAD"})
			return
		}
	}
	t.Fatal("element of an anyOf array inside a parent branch was not discovered")
}

// A required array whose element fields are all optional must still be sent.
func TestRequiredObjectArray_NoRequiredElementFields(t *testing.T) {
	sig := sigsOf(t, `{
	  "type": "object", "required": ["filters"],
	  "properties": {"filters": {"type": "array", "items": {"type": "object",
	    "properties": {"a": {"type": "string"}}}}}
	}`)[0]
	args := buildValid(t, sig, nil)
	if _, ok := args["filters"]; !ok {
		t.Fatalf("required array omitted: %v", args)
	}
}

func TestObjectArray_MinItemsAboveOne(t *testing.T) {
	sig := sigsOf(t, `{
	  "type": "object", "required": ["pairs"],
	  "properties": {"pairs": {"type": "array", "minItems": 2, "items": {"type": "object",
	    "additionalProperties": false, "required": ["k"], "properties": {"k": {"type": "string"}}}}}
	}`)[0]
	args := buildValid(t, sig, map[Path]any{"pairs[0].k": "PAYLOAD"})
	if n := len(args["pairs"].([]any)); n != 2 {
		t.Fatalf("pairs has %d elements, want 2", n)
	}
}

func TestScalarAndNestedArrays_MinItems(t *testing.T) {
	sig := sigsOf(t, `{
	  "type": "object", "required": ["ids", "blobs", "grid"],
	  "properties": {
	    "ids":   {"type": "array", "minItems": 2, "items": {"type": "integer"}},
	    "blobs": {"type": "array", "minItems": 1, "items": {"type": "object"}},
	    "grid":  {"type": "array", "minItems": 1, "items": {"type": "array", "items": {"type": "string"}}}
	  }
	}`)[0]
	p, _ := sig.Param("ids")
	if p.MinItems != 2 || p.Items != "integer" {
		t.Errorf("ids = %+v, want MinItems 2 of integer", p)
	}
	buildValid(t, sig, nil)
}

func TestMinItems_MergeKeepsLarger(t *testing.T) {
	sig := sigsOf(t, `{
	  "type": "object", "required": ["tags"],
	  "properties": {"tags": {"type": "array", "minItems": 3, "items": {"type": "string"}}},
	  "allOf": [{"properties": {"tags": {"minItems": 1}}}]
	}`)[0]
	if p, _ := sig.Param("tags"); p.MinItems != 3 {
		t.Fatalf("MinItems = %d, want 3", p.MinItems)
	}
}

func TestPlaceholderArray_Bounds(t *testing.T) {
	elem := func(string) any { return "x" }
	if arr, ok := PlaceholderArray(Param{Type: "array"}, elem); !ok || len(arr) != 0 {
		t.Errorf("no minimum: got %v, %v; want empty, true", arr, ok)
	}
	if _, ok := PlaceholderArray(Param{MinItems: MaxFillItems + 1}, elem); ok {
		t.Error("a minimum above MaxFillItems must be refused")
	}
	if _, ok := PlaceholderArray(Param{MinItems: -1}, elem); ok {
		t.Error("a negative minimum must be refused")
	}

	// An oversized target-declared minimum leaves the parameter unresolved.
	sig := sigsOf(t, `{"type": "object", "required": ["big"],
	  "properties": {"big": {"type": "array", "minItems": 1000000000, "items": {"type": "string"}}}}`)[0]
	call, _ := sig.Build(Chain{placeholder{}})
	if miss := call.Unresolved(); len(miss) != 1 || miss[0].Path != "big" {
		t.Fatalf("Unresolved = %v, want [big]", miss)
	}
}
