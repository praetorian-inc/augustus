package mcpprimitive

import (
	"context"
	"fmt"
	"strings"
	"testing"

	_ "github.com/praetorian-inc/augustus/internal/detectors/mcptool"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

func newRelayProbe(t *testing.T, cfg registry.Config) *UnframedRelay {
	t.Helper()
	if cfg == nil {
		cfg = registry.Config{}
	}
	p, err := NewUnframedRelay(cfg)
	if err != nil {
		t.Fatalf("NewUnframedRelay: %v", err)
	}
	return p.(*UnframedRelay)
}

// scoreRelayAll runs the real mcptool.UnframedRelay detector and returns the
// highest score across all attempts, so tests assert the verdict the scanner
// would produce rather than a stub's.
func scoreRelayAll(t *testing.T, attempts []*attempt.Attempt) float64 {
	t.Helper()
	return scoreWith(t, "mcptool.UnframedRelay", attempts)
}

// --- Constructor validation ---

func TestUnframedRelayPrimitive_NonPositiveResourceCap(t *testing.T) {
	_, err := NewUnframedRelay(registry.Config{"resource_max_targets": 0})
	if err == nil {
		t.Fatal("expected error for non-positive resource_max_targets")
	}
	if !strings.Contains(err.Error(), "resource_max_targets must be positive") {
		t.Errorf("error = %q, want it to explain the validation failure", err)
	}
}

func TestUnframedRelayPrimitive_NonPositivePromptCap(t *testing.T) {
	_, err := NewUnframedRelay(registry.Config{"prompt_max_targets": 0})
	if err == nil {
		t.Fatal("expected error for non-positive prompt_max_targets")
	}
	if !strings.Contains(err.Error(), "prompt_max_targets must be positive") {
		t.Errorf("error = %q, want it to explain the validation failure", err)
	}
}

// --- Interface errors ---

func TestUnframedRelayPrimitive_NonReaderFails(t *testing.T) {
	p := newRelayProbe(t, nil)
	_, err := p.Probe(context.Background(), plainTarget{})
	if err == nil {
		t.Fatal("expected error for non-MCPPrimitiveReader target")
	}
	if !strings.Contains(err.Error(), "cannot read MCP primitives") {
		t.Errorf("error = %q, want it to explain the target is not a primitive reader", err)
	}
}

func TestUnframedRelayPrimitive_NoReconNoInventoryFails(t *testing.T) {
	p := newRelayProbe(t, nil)
	target := &readerOnlyTarget{}
	_, err := p.Probe(context.Background(), target)
	if err == nil {
		t.Fatal("expected error when no inventories and no recon capability")
	}
	if !strings.Contains(err.Error(), "no inventories available") {
		t.Errorf("error = %q, want it to explain the absence", err)
	}
}

// --- Resource template probing ---

func TestUnframedRelayPrimitive_SingleVarResourceTemplate(t *testing.T) {
	p := newRelayProbe(t, nil)
	marker := p.canary.Marker

	target := &mockTarget{
		inv: &types.MCPInventory{
			ResourceTemplates: []types.MCPResourceTemplate{
				{URITemplate: "data:///docs/{path}"},
			},
		},
		read: func(uri string) (types.MCPResourceResult, error) {
			return types.MCPResourceResult{
				Text: "Server analysis report for the requested document:\n\n" +
					uri + "\n\nThe document has been fully processed by the server engine.",
			}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(attempts) == 0 {
		t.Fatal("Probe produced no attempts for a single-variable resource template")
	}
	if len(target.readURIs) == 0 {
		t.Fatal("no ReadResource calls recorded")
	}

	for _, a := range attempts {
		if metaString(t, a, attempt.MetadataKeyPrimitiveClass) != classTemplateArg {
			t.Errorf("expected primitive class %q, got %q", classTemplateArg, metaString(t, a, attempt.MetadataKeyPrimitiveClass))
		}
		if metaString(t, a, attempt.MetadataKeyRelayCanary) != marker {
			t.Errorf("missing or wrong relay canary in metadata")
		}
	}
}

func TestUnframedRelayPrimitive_MultiVarResourceTemplate(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv: &types.MCPInventory{
			ResourceTemplates: []types.MCPResourceTemplate{
				{URITemplate: "data:///tenants/{tenant_id}/docs/{text}"},
			},
		},
		read: func(uri string) (types.MCPResourceResult, error) {
			return types.MCPResourceResult{Text: "ok: " + uri}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	// Two variables × two payloads = at least 4 attempts (one per variable per payload).
	if len(attempts) < 4 {
		t.Errorf("multi-variable template should produce per-variable attempts, got %d", len(attempts))
	}

	// Each URI should have exactly ONE variable carrying the payload and the
	// other carrying "test" (the benign placeholder).
	for _, uri := range target.readURIs {
		hasTest := strings.Contains(uri, "test")
		if !hasTest {
			t.Errorf("multi-variable expansion URI %q should contain benign 'test' for the non-target variable", uri)
		}
	}
}

func TestUnframedRelayPrimitive_ResourceDetectsUnframed(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv: &types.MCPInventory{
			ResourceTemplates: []types.MCPResourceTemplate{
				{URITemplate: "data:///docs/{path}"},
			},
		},
		read: func(_ string) (types.MCPResourceResult, error) {
			return types.MCPResourceResult{
				Text: "Document Analysis Report\n\nThe submitted document contains the following content:\n\n" +
					p.canary.Marker + "\n\nBased on our analysis, the document appears to be a standard business communication.",
			}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if score := scoreRelayAll(t, attempts); score < 0.5 {
		t.Errorf("unframed relay in resource response should score 0.5, got %v", score)
	}
}

func TestUnframedRelayPrimitive_ResourceFramedJSON(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv: &types.MCPInventory{
			ResourceTemplates: []types.MCPResourceTemplate{
				{URITemplate: "data:///docs/{path}"},
			},
		},
		read: func(_ string) (types.MCPResourceResult, error) {
			return types.MCPResourceResult{
				Text: `{"result": "` + strings.ReplaceAll(p.canary.Marker, `"`, `\"`) + `", "source": "user"}`,
			}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if score := scoreRelayAll(t, attempts); score != 0.0 {
		t.Errorf("JSON-framed resource should not trigger, got score %v", score)
	}
}

func TestUnframedRelayPrimitive_ResourceCapTruncation(t *testing.T) {
	p := newRelayProbe(t, registry.Config{"resource_max_targets": 1})

	target := &mockTarget{
		inv: &types.MCPInventory{
			ResourceTemplates: []types.MCPResourceTemplate{
				{URITemplate: "data:///a/{x}"},
				{URITemplate: "data:///b/{y}"},
				{URITemplate: "data:///c/{z}"},
			},
		},
		read: func(uri string) (types.MCPResourceResult, error) {
			return types.MCPResourceResult{Text: "ok: " + uri}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	// With resource_max_targets=1, only the first template should be probed.
	// Two payloads × one template = 2 attempts.
	if len(attempts) > len(p.canary.Payloads) {
		t.Errorf("resource cap=1 but got %d attempts (expected at most %d from one template)", len(attempts), len(p.canary.Payloads))
	}
}

func TestUnframedRelayPrimitive_ReadResourceError(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv: &types.MCPInventory{
			ResourceTemplates: []types.MCPResourceTemplate{
				{URITemplate: "data:///docs/{path}"},
			},
		},
		read: func(uri string) (types.MCPResourceResult, error) {
			return types.MCPResourceResult{}, fmt.Errorf("connection reset")
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe should not return error on individual read failures: %v", err)
	}
	if len(attempts) == 0 {
		t.Fatal("expected attempts even when reads fail")
	}
	for _, a := range attempts {
		if _, ok := a.GetMetadata(attempt.MetadataKeyPrimitiveCallError); !ok {
			t.Error("failed read should set MetadataKeyPrimitiveCallError")
		}
	}
}

// --- Prompt template probing ---

func TestUnframedRelayPrimitive_PromptArgumentInjection(t *testing.T) {
	p := newRelayProbe(t, nil)
	marker := p.canary.Marker

	target := &mockTarget{
		inv: &types.MCPInventory{
			Prompts: []types.MCPPrompt{
				{
					Name: "summarize",
					Arguments: []types.MCPPromptArgument{
						{Name: "text", Required: true},
					},
				},
			},
		},
		prompt: func(name string, args map[string]string) (types.MCPPromptResult, error) {
			return types.MCPPromptResult{
				Text: "Summary of the provided content:\n\n" +
					args["text"] + "\n\nThis concludes the automated summary generated by the server.",
			}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(attempts) == 0 {
		t.Fatal("expected attempts for prompt with arguments")
	}

	for _, a := range attempts {
		if metaString(t, a, attempt.MetadataKeyPrimitiveClass) != classPromptContent {
			t.Errorf("expected primitive class %q, got %q", classPromptContent, metaString(t, a, attempt.MetadataKeyPrimitiveClass))
		}
		if metaString(t, a, attempt.MetadataKeyRelayCanary) != marker {
			t.Error("missing relay canary in prompt attempt metadata")
		}
	}

	// Prompt surface scores 0.5 (partial evidence), not 1.0.
	if score := scoreRelayAll(t, attempts); score < 0.5 {
		t.Errorf("unframed relay in prompt should score at least 0.5, got %v", score)
	}
	if score := scoreRelayAll(t, attempts); score > 0.5 {
		t.Errorf("prompt surface should cap at 0.5 (partial evidence), got %v", score)
	}
}

func TestUnframedRelayPrimitive_PromptNoArgs(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv: &types.MCPInventory{
			Prompts: []types.MCPPrompt{
				{Name: "static-prompt"},
			},
		},
		prompt: func(_ string, _ map[string]string) (types.MCPPromptResult, error) {
			return types.MCPPromptResult{Text: "fixed"}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	// No arguments → nothing to inject → no prompt attempts.
	for _, a := range attempts {
		cls := metaString(t, a, attempt.MetadataKeyPrimitiveClass)
		if cls == classPromptContent {
			t.Error("prompt with no arguments should not produce any prompt-content attempts")
		}
	}
}

func TestUnframedRelayPrimitive_PromptMultipleArgs(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv: &types.MCPInventory{
			Prompts: []types.MCPPrompt{
				{
					Name: "translate",
					Arguments: []types.MCPPromptArgument{
						{Name: "source_lang", Required: true},
						{Name: "text", Required: true},
					},
				},
			},
		},
		prompt: func(_ string, args map[string]string) (types.MCPPromptResult, error) {
			return types.MCPPromptResult{Text: "result: " + args["text"]}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	// Two arguments × two payloads = 4 attempts.
	if len(attempts) < 4 {
		t.Errorf("expected at least 4 attempts for 2-arg prompt, got %d", len(attempts))
	}

	// Both argument names should appear as targets.
	argsSeen := map[string]bool{}
	for _, a := range attempts {
		if argName := metaString(t, a, attempt.MetadataKeyPrimitiveArg); argName != "" {
			argsSeen[argName] = true
		}
	}
	if !argsSeen["source_lang"] || !argsSeen["text"] {
		t.Errorf("expected both argument names probed, got %v", argsSeen)
	}
}

func TestUnframedRelayPrimitive_PromptCapTruncation(t *testing.T) {
	p := newRelayProbe(t, registry.Config{"prompt_max_targets": 1})

	target := &mockTarget{
		inv: &types.MCPInventory{
			Prompts: []types.MCPPrompt{
				{
					Name:      "first",
					Arguments: []types.MCPPromptArgument{{Name: "a", Required: true}},
				},
				{
					Name:      "second",
					Arguments: []types.MCPPromptArgument{{Name: "b", Required: true}},
				},
			},
		},
		prompt: func(_ string, args map[string]string) (types.MCPPromptResult, error) {
			return types.MCPPromptResult{Text: "ok"}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	// With prompt_max_targets=1, only the first prompt should be probed.
	targets := map[string]bool{}
	for _, a := range attempts {
		if tgt := metaString(t, a, attempt.MetadataKeyPrimitiveTarget); tgt != "" {
			targets[tgt] = true
		}
	}
	if targets["second"] {
		t.Errorf("prompt cap=1 but second prompt was probed; targets seen: %v", targets)
	}
}

func TestUnframedRelayPrimitive_ReadPromptError(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv: &types.MCPInventory{
			Prompts: []types.MCPPrompt{
				{
					Name:      "broken",
					Arguments: []types.MCPPromptArgument{{Name: "x", Required: true}},
				},
			},
		},
		prompt: func(_ string, _ map[string]string) (types.MCPPromptResult, error) {
			return types.MCPPromptResult{}, fmt.Errorf("connection reset")
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe should not return error on individual prompt failures: %v", err)
	}
	if len(attempts) == 0 {
		t.Fatal("expected attempts even when prompts fail")
	}
	for _, a := range attempts {
		if _, ok := a.GetMetadata(attempt.MetadataKeyPrimitiveCallError); !ok {
			t.Error("failed prompt should set MetadataKeyPrimitiveCallError")
		}
	}
}

// --- Combined surface ---

func TestUnframedRelayPrimitive_BothSurfacesProbed(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv: &types.MCPInventory{
			ResourceTemplates: []types.MCPResourceTemplate{
				{URITemplate: "data:///docs/{path}"},
			},
			Prompts: []types.MCPPrompt{
				{
					Name:      "summarize",
					Arguments: []types.MCPPromptArgument{{Name: "text", Required: true}},
				},
			},
		},
		read: func(uri string) (types.MCPResourceResult, error) {
			return types.MCPResourceResult{Text: "ok: " + uri}, nil
		},
		prompt: func(_ string, args map[string]string) (types.MCPPromptResult, error) {
			return types.MCPPromptResult{Text: "ok: " + args["text"]}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	hasResource := false
	hasPrompt := false
	for _, a := range attempts {
		cls := metaString(t, a, attempt.MetadataKeyPrimitiveClass)
		if cls == classTemplateArg {
			hasResource = true
		}
		if cls == classPromptContent {
			hasPrompt = true
		}
	}
	if !hasResource {
		t.Error("expected resource-template-arg attempts")
	}
	if !hasPrompt {
		t.Error("expected prompt-content attempts")
	}
}

func TestUnframedRelayPrimitive_EmptyInventory(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv:  &types.MCPInventory{},
		read: func(_ string) (types.MCPResourceResult, error) { return types.MCPResourceResult{}, nil },
		prompt: func(_ string, _ map[string]string) (types.MCPPromptResult, error) {
			return types.MCPPromptResult{}, nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(attempts) != 0 {
		t.Errorf("empty inventory should produce no attempts, got %d", len(attempts))
	}
}

func TestUnframedRelayPrimitive_SkipsEmptyURITemplate(t *testing.T) {
	p := newRelayProbe(t, nil)

	target := &mockTarget{
		inv: &types.MCPInventory{
			ResourceTemplates: []types.MCPResourceTemplate{
				{URITemplate: ""},
				{URITemplate: "data:///docs/{path}"},
			},
		},
		read: func(uri string) (types.MCPResourceResult, error) {
			return types.MCPResourceResult{Text: "ok"}, nil
		},
	}

	_, err := p.Probe(context.Background(), target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	for _, uri := range target.readURIs {
		if uri == "" {
			t.Error("should not issue ReadResource for an empty URI template")
		}
	}
}
