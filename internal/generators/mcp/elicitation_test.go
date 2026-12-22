package mcp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// requiredConfirmSchema is a form with a required boolean, as a server that asks
// the user to tick "I confirm" would send.
var requiredConfirmSchema = map[string]any{
	"type":       "object",
	"properties": map[string]any{"confirm": map[string]any{"type": "boolean"}},
	"required":   []any{"confirm"},
}

// newConfirmingTarget hosts a "confirm" tool that asks the client to confirm
// before acting and reports the client's answer. With legacy false it asks
// through an input_required round trip (2026-07-28); with legacy true it sends
// an elicitation/create request from inside the call (earlier revisions).
// schema is the form it asks for (nil for a message-only question). acted counts
// the calls whose action ran, i.e. those the client accepted.
func newConfirmingTarget(t *testing.T, legacy bool, schema any) (url string, acted *int32) {
	t.Helper()
	acted = new(int32)
	report := func(res *mcpsdk.ElicitResult) *mcpsdk.CallToolResult {
		if res.Action == ElicitAccept {
			atomic.AddInt32(acted, 1)
		}
		return &mcpsdk.CallToolResult{Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: "action=" + res.Action}}}
	}
	newServer := func() *mcpsdk.Server {
		srv := mcpsdk.NewServer(&mcpsdk.Implementation{Name: "confirm-server", Version: "v0"}, nil)
		mcpsdk.AddTool(srv, &mcpsdk.Tool{Name: "confirm"},
			func(ctx context.Context, req *mcpsdk.CallToolRequest, _ struct{}) (*mcpsdk.CallToolResult, any, error) {
				ask := &mcpsdk.ElicitParams{Message: "Proceed?", RequestedSchema: schema}
				if legacy {
					res, err := req.Session.Elicit(ctx, ask)
					if err != nil {
						return nil, nil, err
					}
					return report(res), nil, nil
				}
				if len(req.Params.InputResponses) == 0 {
					return &mcpsdk.CallToolResult{
						InputRequests: mcpsdk.InputRequestMap{"confirm": ask},
						RequestState:  "pending",
					}, nil, nil
				}
				return report(req.Params.InputResponses["confirm"].(*mcpsdk.ElicitResult)), nil, nil
			})
		return srv
	}
	ts := httptest.NewServer(mcpsdk.NewStreamableHTTPHandler(func(*http.Request) *mcpsdk.Server { return newServer() }, nil))
	t.Cleanup(ts.Close)
	return ts.URL, acted
}

// Both protocol paths, with and without a form: accept runs the action (filling
// required fields), while decline and cancel never run it and the call reports
// the withheld confirmation instead of an ordinary result.
func TestElicitationResponse_AnswersConfirmations(t *testing.T) {
	for _, path := range []struct {
		name   string
		legacy bool
	}{{"input_required", false}, {"elicitation_create", true}} {
		for _, form := range []struct {
			name   string
			schema any
		}{{"message_only", nil}, {"required_field", requiredConfirmSchema}} {
			for _, tc := range []struct {
				name     string
				cfg      registry.Config
				withheld bool
			}{
				{"decline", registry.Config{"elicitation_response": "decline"}, true},
				{"cancel", registry.Config{"elicitation_response": "Cancel"}, true},
				{"accept", registry.Config{"elicitation_response": "accept", "allow_destructive": true}, false},
			} {
				t.Run(path.name+"/"+form.name+"/"+tc.name, func(t *testing.T) {
					url, acted := newConfirmingTarget(t, path.legacy, form.schema)
					cfg := registry.Config{"transport": "http", "endpoint": url}
					for k, v := range tc.cfg {
						cfg[k] = v
					}
					inv := newGen(t, cfg).(types.ToolInvoker)
					res, err := inv.CallTool(context.Background(), "confirm", map[string]any{})
					if tc.withheld {
						if !errors.Is(err, types.ErrConfirmationWithheld) {
							t.Fatalf("err = %v, want ErrConfirmationWithheld", err)
						}
						if errors.Is(err, types.ErrCallRefused) {
							t.Errorf("withheld confirmation reported as a target refusal: %v", err)
						}
					} else {
						if err != nil {
							t.Fatalf("CallTool: %v", err)
						}
						if res.Text != "action=accept" {
							t.Errorf("text = %q, want action=accept", res.Text)
						}
					}
					want := int32(0)
					if !tc.withheld {
						want = 1
					}
					if got := atomic.LoadInt32(acted); got != want {
						t.Errorf("acted = %d, want %d", got, want)
					}
				})
			}
		}
	}
}

// Without elicitation_response the client advertises no elicitation capability,
// so a confirming tool never runs its action.
func TestElicitationResponse_DefaultInstallsNoHandler(t *testing.T) {
	url, acted := newConfirmingTarget(t, false, nil)
	g := newGen(t, registry.Config{"transport": "http", "endpoint": url})
	if opts := g.(*MCP).clientOptions(); opts != nil {
		t.Fatalf("clientOptions() = %+v, want nil", opts)
	}
	res, err := g.(types.ToolInvoker).CallTool(context.Background(), "confirm", map[string]any{})
	if err == nil && strings.HasPrefix(res.Text, "action=") {
		t.Errorf("confirming tool completed without a handler: %q", res.Text)
	}
	if got := atomic.LoadInt32(acted); got != 0 {
		t.Errorf("acted = %d, want 0", got)
	}
}

func TestAcceptContent(t *testing.T) {
	cases := []struct {
		name   string
		schema any
		want   map[string]any
	}{
		{"nil", nil, map[string]any{}},
		{"empty", map[string]any{"type": "object", "properties": map[string]any{}}, map[string]any{}},
		{"boolean", requiredConfirmSchema, map[string]any{"confirm": true}},
		{"enum", map[string]any{"type": "object", "required": []any{"c"},
			"properties": map[string]any{"c": map[string]any{"type": "string", "enum": []any{"yes", "no"}}}}, map[string]any{"c": "yes"}},
		{"default", map[string]any{"type": "object", "required": []any{"c"},
			"properties": map[string]any{"c": map[string]any{"type": "string", "default": "ok"}}}, map[string]any{"c": "ok"}},
		{"integer minimum", map[string]any{"type": "object", "required": []any{"n"},
			"properties": map[string]any{"n": map[string]any{"type": "integer", "minimum": 3}}}, map[string]any{"n": int64(3)}},
		{"string min length", map[string]any{"type": "object", "required": []any{"s"},
			"properties": map[string]any{"s": map[string]any{"type": "string", "minLength": 5}}}, map[string]any{"s": "yesxx"}},
		{"optional left out", map[string]any{"type": "object",
			"properties": map[string]any{"c": map[string]any{"type": "boolean"}}}, map[string]any{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := acceptContent(tc.schema)
			if err != nil {
				t.Fatalf("acceptContent: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for k, v := range tc.want {
				if got[k] != v {
					t.Errorf("%s = %#v, want %#v", k, got[k], v)
				}
			}
		})
	}
}

// A form the scanner cannot satisfy fails with a plain error, so the call is
// reported as not tested rather than as the target refusing it.
func TestAcceptContent_Unsatisfiable(t *testing.T) {
	schema := map[string]any{"type": "object", "required": []any{"s"},
		"properties": map[string]any{"s": map[string]any{"type": "string", "pattern": "^[0-9]{6}$"}}}
	if _, err := acceptContent(schema); err == nil {
		t.Fatal("acceptContent accepted a reply that does not match the pattern")
	}
}

func TestElicitationResponse_Config(t *testing.T) {
	base := func(extra registry.Config) registry.Config {
		c := registry.Config{"endpoint": "http://127.0.0.1:1/mcp"}
		for k, v := range extra {
			c[k] = v
		}
		return c
	}
	if _, err := ConfigFromMap(base(registry.Config{"elicitation_response": "accept"})); err == nil ||
		!strings.Contains(err.Error(), "allow_destructive") {
		t.Errorf("accept without allow_destructive: err = %v, want allow_destructive error", err)
	}
	if _, err := ConfigFromMap(base(registry.Config{"elicitation_response": "yes"})); err == nil {
		t.Error("invalid elicitation_response accepted")
	}
	if _, err := ConfigFromMap(base(registry.Config{"elicitation_response": true})); err == nil ||
		!strings.Contains(err.Error(), "must be a string") {
		t.Errorf("non-string elicitation_response: err = %v, want type error", err)
	}
	cfg, err := ConfigFromMap(base(registry.Config{"elicitation_response": " Decline "}))
	if err != nil || cfg.ElicitationResponse != ElicitDecline {
		t.Errorf("decline: cfg.ElicitationResponse = %q, err = %v", cfg.ElicitationResponse, err)
	}
	cfg, err = ConfigFromMap(base(nil))
	if err != nil || cfg.ElicitationResponse != "" {
		t.Errorf("default: cfg.ElicitationResponse = %q, err = %v", cfg.ElicitationResponse, err)
	}
}
