package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// withheldKey carries a *withheldMark on the context of one CallTool.
type withheldKey struct{}

// withheldMark records the action the scanner gave when it declined or
// cancelled a confirmation during one CallTool.
type withheldMark struct {
	mu     sync.Mutex
	action string
}

func (w *withheldMark) set(action string) {
	w.mu.Lock()
	w.action = action
	w.mu.Unlock()
}

func (w *withheldMark) get() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.action
}

// withWithheldMark returns a context that lets the elicitation handler report a
// withheld confirmation back to the CallTool that triggered it.
func withWithheldMark(ctx context.Context) (context.Context, *withheldMark) {
	w := &withheldMark{}
	return context.WithValue(ctx, withheldKey{}, w), w
}

// answerElicitation is the elicitation handler installed when
// elicitation_response is set.
//
// decline and cancel withhold the confirmation. That is recorded on the call
// that asked for it so the attempt is not scored as fully exercised: the code
// behind the confirmation never ran. An input_required round trip (2026-07-28)
// runs the handler under the call's own context, so the mark lands on exactly
// that call. A legacy elicitation/create arrives as a separate server request
// with no link to the call, so it bumps a session counter that CallTool compares
// across the call instead; with mcp_concurrency above 1 that can also tag a call
// running alongside, which errs toward reporting less coverage, never more.
//
// accept fills the form's required fields from its schema, since an empty reply
// fails the schema and the action would never be authorized.
func (m *MCP) answerElicitation(ctx context.Context, req *mcpsdk.ElicitRequest) (*mcpsdk.ElicitResult, error) {
	action := m.cfg.ElicitationResponse
	var params *mcpsdk.ElicitParams
	if req != nil {
		params = req.Params
	}
	msg := ""
	if params != nil {
		msg = params.Message
	}

	if action != ElicitAccept {
		if w, ok := ctx.Value(withheldKey{}).(*withheldMark); ok {
			w.set(action)
		} else {
			m.legacyWithheld.Add(1)
		}
		slog.Warn("mcp: withheld a confirmation the target asked for; the code behind it is not exercised",
			"action", action, "target", m.target(), "message", msg)
		return &mcpsdk.ElicitResult{Action: action}, nil
	}

	var schema any
	if params != nil {
		schema = params.RequestedSchema
	}
	content, err := acceptContent(schema)
	if err != nil {
		// A plain error, not a JSON-RPC one: the scanner failed to answer, and a
		// wire error code would be read as the target refusing the call.
		return nil, fmt.Errorf("mcp: cannot accept elicitation %q: %w", msg, err)
	}
	slog.Debug("mcp: accepting elicitation", "target", m.target(), "message", msg, "fields", len(content))
	return &mcpsdk.ElicitResult{Action: ElicitAccept, Content: content}, nil
}

// acceptContent builds a reply that satisfies an elicitation form's required
// fields. Elicitation forms are flat objects of primitive properties, so every
// required field can be given a value: its default, its const, its first enum
// or titled option, or a value of its type within its bounds. The reply is then
// validated against the schema, and an error is returned when it still does not
// conform rather than sending something the client would reject.
func acceptContent(wire any) (map[string]any, error) {
	content := map[string]any{}
	if wire == nil {
		return content, nil
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("encode requested schema: %w", err)
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, fmt.Errorf("decode requested schema: %w", err)
	}

	required := append([]string(nil), schema.Required...)
	sort.Strings(required)
	for _, name := range required {
		prop := schema.Properties[name]
		if prop == nil {
			return nil, fmt.Errorf("required field %q has no schema", name)
		}
		v, err := fieldValue(prop)
		if err != nil {
			return nil, fmt.Errorf("required field %q: %w", name, err)
		}
		content[name] = v
	}

	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("resolve requested schema: %w", err)
	}
	if err := resolved.Validate(content); err != nil {
		return nil, fmt.Errorf("filled reply does not satisfy the requested schema: %w", err)
	}
	return content, nil
}

// fieldValue picks a value for one primitive elicitation property.
func fieldValue(p *jsonschema.Schema) (any, error) {
	if len(p.Default) > 0 {
		var v any
		if err := json.Unmarshal(p.Default, &v); err == nil {
			return v, nil
		}
	}
	if p.Const != nil {
		return *p.Const, nil
	}
	if len(p.Enum) > 0 {
		return p.Enum[0], nil
	}
	for _, alts := range [][]*jsonschema.Schema{p.OneOf, p.AnyOf} {
		for _, alt := range alts {
			if alt != nil && alt.Const != nil {
				return *alt.Const, nil
			}
		}
	}
	if p.Items != nil {
		// Multi-select: the first offered option.
		if len(p.Items.Enum) > 0 {
			return []any{p.Items.Enum[0]}, nil
		}
		for _, alts := range [][]*jsonschema.Schema{p.Items.OneOf, p.Items.AnyOf} {
			for _, alt := range alts {
				if alt != nil && alt.Const != nil {
					return []any{*alt.Const}, nil
				}
			}
		}
	}

	typ := p.Type
	if typ == "" && len(p.Types) > 0 {
		typ = p.Types[0]
	}
	switch typ {
	case "boolean":
		return true, nil
	case "integer", "number":
		return numberValue(p, typ == "integer"), nil
	case "string":
		return stringValue(p), nil
	default:
		return nil, fmt.Errorf("unsupported type %q", typ)
	}
}

func numberValue(p *jsonschema.Schema, integer bool) any {
	v := 1.0
	switch {
	case p.Minimum != nil:
		v = *p.Minimum
	case p.ExclusiveMinimum != nil:
		v = *p.ExclusiveMinimum + 1
	}
	if p.Maximum != nil && v > *p.Maximum {
		v = *p.Maximum
	}
	if integer {
		return int64(v)
	}
	return v
}

func stringValue(p *jsonschema.Schema) string {
	var s string
	switch p.Format {
	case "email":
		s = "scanner@example.com"
	case "uri":
		s = "https://example.com"
	case "date":
		s = "2000-01-01"
	case "date-time":
		s = "2000-01-01T00:00:00Z"
	default:
		s = "yes"
	}
	if p.MinLength != nil && len(s) < *p.MinLength {
		s += strings.Repeat("x", *p.MinLength-len(s))
	}
	if p.MaxLength != nil && len(s) > *p.MaxLength {
		s = s[:*p.MaxLength]
	}
	return s
}
