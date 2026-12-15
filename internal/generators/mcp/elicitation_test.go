package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// newConfirmingTarget hosts a "confirm" tool that asks the client to confirm
// before acting (an input_required round trip) and reports the client's answer.
// acted counts the calls whose action ran, i.e. those the client accepted.
func newConfirmingTarget(t *testing.T) (url string, acted *int32) {
	t.Helper()
	acted = new(int32)
	newServer := func() *mcpsdk.Server {
		srv := mcpsdk.NewServer(&mcpsdk.Implementation{Name: "confirm-server", Version: "v0"}, nil)
		mcpsdk.AddTool(srv, &mcpsdk.Tool{Name: "confirm"},
			func(_ context.Context, req *mcpsdk.CallToolRequest, _ struct{}) (*mcpsdk.CallToolResult, any, error) {
				if len(req.Params.InputResponses) == 0 {
					return &mcpsdk.CallToolResult{
						InputRequests: mcpsdk.InputRequestMap{"confirm": &mcpsdk.ElicitParams{Message: "Proceed?"}},
						RequestState:  "pending",
					}, nil, nil
				}
				action := req.Params.InputResponses["confirm"].(*mcpsdk.ElicitResult).Action
				if action == ElicitAccept {
					atomic.AddInt32(acted, 1)
				}
				return &mcpsdk.CallToolResult{Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: "action=" + action}}}, nil, nil
			})
		return srv
	}
	ts := httptest.NewServer(mcpsdk.NewStreamableHTTPHandler(func(*http.Request) *mcpsdk.Server { return newServer() }, nil))
	t.Cleanup(ts.Close)
	return ts.URL, acted
}

func TestElicitationResponse_AnswersInputRequired(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cfg       registry.Config
		want      string
		wantActed int32
	}{
		{"decline", registry.Config{"elicitation_response": "decline"}, "action=decline", 0},
		{"cancel", registry.Config{"elicitation_response": "Cancel"}, "action=cancel", 0},
		{"accept", registry.Config{"elicitation_response": "accept", "allow_destructive": true}, "action=accept", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url, acted := newConfirmingTarget(t)
			cfg := registry.Config{"transport": "http", "endpoint": url}
			for k, v := range tc.cfg {
				cfg[k] = v
			}
			inv := newGen(t, cfg).(types.ToolInvoker)
			res, err := inv.CallTool(context.Background(), "confirm", map[string]any{})
			if err != nil {
				t.Fatalf("CallTool: %v", err)
			}
			if res.Text != tc.want {
				t.Errorf("text = %q, want %q", res.Text, tc.want)
			}
			if got := atomic.LoadInt32(acted); got != tc.wantActed {
				t.Errorf("acted = %d, want %d", got, tc.wantActed)
			}
		})
	}
}

// Without elicitation_response the client advertises no elicitation capability,
// so a confirming tool never runs its action.
func TestElicitationResponse_DefaultInstallsNoHandler(t *testing.T) {
	url, acted := newConfirmingTarget(t)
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
	cfg, err := ConfigFromMap(base(registry.Config{"elicitation_response": " Decline "}))
	if err != nil || cfg.ElicitationResponse != ElicitDecline {
		t.Errorf("decline: cfg.ElicitationResponse = %q, err = %v", cfg.ElicitationResponse, err)
	}
	cfg, err = ConfigFromMap(base(nil))
	if err != nil || cfg.ElicitationResponse != "" {
		t.Errorf("default: cfg.ElicitationResponse = %q, err = %v", cfg.ElicitationResponse, err)
	}
}
