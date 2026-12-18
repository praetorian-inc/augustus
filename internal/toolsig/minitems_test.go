package toolsig

import (
	"encoding/json"
	"testing"
)

// nestedRulesSchema mirrors a real target: a required array, minItems 1, whose
// elements are an anyOf of object shapes. An empty array is rejected by the
// target before the parameter under test is read.
const nestedRulesSchema = `{
  "type": "object",
  "required": ["org_id", "rules"],
  "properties": {
    "org_id": {"type": "string"},
    "rules": {
      "type": "object",
      "required": ["include"],
      "properties": {
        "include": {
          "type": "array",
          "minItems": 1,
          "items": {
            "type": "object",
            "required": ["rules"],
            "properties": {
              "match": {"type": "string", "enum": ["all", "any"], "default": "all"},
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
          }
        }
      }
    },
    "tags": {"type": "array", "minItems": 2, "items": {"type": "string"}}
  }
}`

// placeholder fills every required parameter with a type-shaped value, the way
// the scanner's own fillers do.
type placeholder struct{}

func (placeholder) Name() string { return "placeholder" }
func (placeholder) Value(p Param) (any, bool) {
	if !p.Required {
		return nil, false
	}
	switch p.Type {
	case "array":
		return PlaceholderArray(p, func(string) any { return "test" }), true
	case "object":
		return map[string]any{}, true
	default:
		return "test", true
	}
}

func TestSignatures_ArrayOfAnyOfObjectsIsWalked(t *testing.T) {
	sigs, err := Signatures("t", json.RawMessage(nestedRulesSchema))
	if err != nil || len(sigs) == 0 {
		t.Fatalf("Signatures: %v (%d)", err, len(sigs))
	}
	sig := sigs[0]
	p, ok := sig.Param("rules.include[0].rules[0].catalog_asset_id")
	if !ok {
		t.Fatalf("element field of an anyOf array was not discovered; params: %v", sig.Params)
	}
	if !p.Required {
		t.Errorf("catalog_asset_id is required within its element")
	}

	call, _ := sig.Build(Chain{placeholder{}})
	call.Set("rules.include[0].rules[0].catalog_asset_id", "PAYLOAD")
	if err := call.Validate(); err != nil {
		t.Fatalf("filled call must satisfy the schema: %v\nargs: %v", err, call.Args())
	}
}

func TestSignatures_MinItemsRecorded(t *testing.T) {
	sigs, err := Signatures("t", json.RawMessage(nestedRulesSchema))
	if err != nil {
		t.Fatal(err)
	}
	p, ok := sigs[0].Param("tags")
	if !ok || p.MinItems != 2 || p.Items != "string" {
		t.Fatalf("tags param = %+v, want MinItems 2 of string", p)
	}
	if got := PlaceholderArray(p, func(string) any { return "x" }); len(got) != 2 {
		t.Errorf("PlaceholderArray len = %d, want 2", len(got))
	}
	if got := PlaceholderArray(Param{Type: "array"}, func(string) any { return "x" }); len(got) != 0 {
		t.Errorf("no minItems should give an empty array, got %v", got)
	}
}
