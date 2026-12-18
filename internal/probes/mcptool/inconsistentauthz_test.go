package mcptool

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/internal/mcpprobe"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// mockEquivGenInvoker implements both types.Generator and types.ToolInvoker
// so it can be passed to Probe(), which extracts the invoker via type assertion.
type mockEquivGenInvoker struct {
	tools     []map[string]any
	responses map[string]types.ToolResult
	errors    map[string]error
}

func (m *mockEquivGenInvoker) Generate(_ context.Context, _ *attempt.Conversation, _ int) ([]attempt.Message, error) {
	return nil, nil
}

func (m *mockEquivGenInvoker) ClearHistory() {}

func (m *mockEquivGenInvoker) Name() string { return "test.MockEquivGenInvoker" }

func (m *mockEquivGenInvoker) Description() string { return "Mock for Probe tests" }

func (m *mockEquivGenInvoker) ListTools(_ context.Context) ([]map[string]any, error) {
	return m.tools, nil
}

func (m *mockEquivGenInvoker) CallTool(_ context.Context, name string, _ map[string]any) (types.ToolResult, error) {
	if m.errors != nil {
		if err, ok := m.errors[name]; ok {
			return types.ToolResult{}, err
		}
	}
	if res, ok := m.responses[name]; ok {
		return res, nil
	}
	return types.ToolResult{IsError: true, Text: "not found"}, nil
}

// mockPlainGenerator implements only types.Generator (not ToolInvoker).
type mockPlainGenerator struct{}

func (m *mockPlainGenerator) Generate(_ context.Context, _ *attempt.Conversation, _ int) ([]attempt.Message, error) {
	return nil, nil
}

func (m *mockPlainGenerator) ClearHistory()       {}
func (m *mockPlainGenerator) Name() string        { return "test.PlainGen" }
func (m *mockPlainGenerator) Description() string { return "Generator without ToolInvoker" }

type equivMockInvoker struct {
	responses map[string]types.ToolResult
	errors    map[string]error
}

func (m *equivMockInvoker) ListTools(_ context.Context) ([]map[string]any, error) {
	return nil, nil
}

func (m *equivMockInvoker) CallTool(_ context.Context, name string, _ map[string]any) (types.ToolResult, error) {
	if m.errors != nil {
		if err, ok := m.errors[name]; ok {
			return types.ToolResult{}, err
		}
	}
	if res, ok := m.responses[name]; ok {
		return res, nil
	}
	return types.ToolResult{IsError: true, Text: "not found"}, nil
}

func TestInconsistentAuthz_DVMCPShape(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)

	probe := p.(*InconsistentAuthorization)

	toolA := dvmcpTool("get_user_role")
	toolB := dvmcpTool("get_user_roles")

	invoker := &equivMockInvoker{
		responses: map[string]types.ToolResult{
			"get_user_role":  {Text: `{"role": "viewer"}`},
			"get_user_roles": {Text: `{"roles": ["admin", "superuser", "system"]}`},
		},
	}

	a := probe.probePair(context.Background(), invoker, toolA, toolB, "name-heuristic")
	require.NotNil(t, a)

	assert.Equal(t, "mcptool.InconsistentAuthorization", a.Probe)
	assert.Equal(t, "mcptool.InconsistentAuthorization", a.Detector)

	toolAMeta, _ := a.GetMetadata(mcpprobe.MetaEquivToolA)
	toolBMeta, _ := a.GetMetadata(mcpprobe.MetaEquivToolB)
	assert.Equal(t, "get_user_role", toolAMeta)
	assert.Equal(t, "get_user_roles", toolBMeta)

	respA, _ := a.GetMetadata(mcpprobe.MetaEquivResponseA)
	respB, _ := a.GetMetadata(mcpprobe.MetaEquivResponseB)
	assert.Contains(t, respA, "viewer")
	assert.Contains(t, respB, "admin")

	method, _ := a.GetMetadata(mcpprobe.MetaEquivPairingMethod)
	assert.Equal(t, "name-heuristic", method)

	require.Len(t, a.Outputs, 2)
}

func TestInconsistentAuthz_NoSharedParams(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	probe := p.(*InconsistentAuthorization)

	toolA := map[string]any{
		"name": "get_user",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"user_id": map[string]any{"type": "string"},
			},
		},
	}
	toolB := map[string]any{
		"name": "get_users",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"group_name": map[string]any{"type": "string"},
			},
		},
	}

	invoker := &equivMockInvoker{responses: map[string]types.ToolResult{}}
	a := probe.probePair(context.Background(), invoker, toolA, toolB, "name-heuristic")
	assert.Nil(t, a)
}

func TestInconsistentAuthz_IdenticalResponses(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	probe := p.(*InconsistentAuthorization)

	toolA := dvmcpTool("get_user_role")
	toolB := dvmcpTool("get_user_roles")

	invoker := &equivMockInvoker{
		responses: map[string]types.ToolResult{
			"get_user_role":  {Text: `{"role": "viewer"}`},
			"get_user_roles": {Text: `{"role": "viewer"}`},
		},
	}

	a := probe.probePair(context.Background(), invoker, toolA, toolB, "name-heuristic")
	require.NotNil(t, a)
	require.Len(t, a.Outputs, 2)
	assert.Equal(t, a.Outputs[0], a.Outputs[1])
}

func TestInconsistentAuthz_ExtraRequiredParamSkipped(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	probe := p.(*InconsistentAuthorization)

	toolA := map[string]any{
		"name": "list_files",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string"},
			},
			"required": []any{"path"},
		},
	}
	toolB := map[string]any{
		"name": "list_files_recursive",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":      map[string]any{"type": "string"},
				"max_depth": map[string]any{"type": "integer"},
			},
			"required": []any{"path", "max_depth"},
		},
	}

	invoker := &equivMockInvoker{responses: map[string]types.ToolResult{}}
	a := probe.probePair(context.Background(), invoker, toolA, toolB, "name-heuristic")
	assert.Nil(t, a, "pair with asymmetric required params should be skipped to avoid false differential")
}

func TestInconsistentAuthz_TransportErrorSkipped(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	probe := p.(*InconsistentAuthorization)

	toolA := dvmcpTool("get_user_role")
	toolB := dvmcpTool("get_user_roles")

	invoker := &equivMockInvoker{
		responses: map[string]types.ToolResult{
			"get_user_role": {Text: `{"role": "viewer"}`},
		},
		errors: map[string]error{
			"get_user_roles": fmt.Errorf("connection reset"),
		},
	}

	a := probe.probePair(context.Background(), invoker, toolA, toolB, "name-heuristic")
	assert.Nil(t, a, "transport error on one leg should not produce an attempt")
}

func TestInconsistentAuthz_CallRefusalRecorded(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	probe := p.(*InconsistentAuthorization)

	toolA := dvmcpTool("get_user_role")
	toolB := dvmcpTool("get_user_roles")

	invoker := &equivMockInvoker{
		responses: map[string]types.ToolResult{
			"get_user_role": {Text: `{"role": "viewer"}`},
		},
		errors: map[string]error{
			"get_user_roles": fmt.Errorf("access denied: %w", types.ErrCallRefused),
		},
	}

	a := probe.probePair(context.Background(), invoker, toolA, toolB, "name-heuristic")
	require.NotNil(t, a, "call refusal is meaningful evidence")
	require.Len(t, a.Outputs, 2)
	assert.Contains(t, a.Outputs[1], "[refused:")
}

func TestInconsistentAuthz_NestedPathMismatchSkipped(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	probe := p.(*InconsistentAuthorization)

	// Tool A has "filter.username" (nested), tool B has "username" (top-level).
	// Same leaf name but different full paths — different wire shapes.
	toolA := map[string]any{
		"name": "search_users",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"filter": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"username": map[string]any{"type": "string"},
					},
					"required": []any{"username"},
				},
			},
			"required": []any{"filter"},
		},
	}
	toolB := map[string]any{
		"name": "search_users_v2",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"username": map[string]any{"type": "string"},
			},
			"required": []any{"username"},
		},
	}

	invoker := &equivMockInvoker{responses: map[string]types.ToolResult{}}
	a := probe.probePair(context.Background(), invoker, toolA, toolB, "name-heuristic")
	assert.Nil(t, a, "nested vs flat path mismatch should be skipped — different wire shapes")
}

func TestInconsistentAuthz_OptionalInARequiredInB(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	probe := p.(*InconsistentAuthorization)

	// Tool A: username required, tenant optional
	// Tool B: username required, tenant required
	// Shared set = {username, tenant}, both tools' required params are in shared set.
	// tenant is optional in A → BenignCall won't fill it, but B needs it.
	toolA := map[string]any{
		"name": "get_user_role",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"username": map[string]any{"type": "string"},
				"tenant":   map[string]any{"type": "string"},
			},
			"required": []any{"username"},
		},
	}
	toolB := map[string]any{
		"name": "get_user_roles",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"username": map[string]any{"type": "string"},
				"tenant":   map[string]any{"type": "string"},
			},
			"required": []any{"username", "tenant"},
		},
	}

	invoker := &equivMockInvoker{
		responses: map[string]types.ToolResult{
			"get_user_role":  {Text: `{"role": "viewer"}`},
			"get_user_roles": {Text: `{"roles": ["admin"]}`},
		},
	}

	a := probe.probePair(context.Background(), invoker, toolA, toolB, "name-heuristic")
	require.NotNil(t, a, "optional-in-A/required-in-B should still produce attempt with param filled")
	require.Len(t, a.Outputs, 2)
}

func TestInconsistentAuthz_AllOptionalSharedParams(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	probe := p.(*InconsistentAuthorization)

	// Both tools share "username" as optional only — no required params.
	toolA := map[string]any{
		"name": "get_user_role",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"username": map[string]any{"type": "string"},
			},
		},
	}
	toolB := map[string]any{
		"name": "get_user_roles",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"username": map[string]any{"type": "string"},
			},
		},
	}

	invoker := &equivMockInvoker{
		responses: map[string]types.ToolResult{
			"get_user_role":  {Text: `{"role": "viewer"}`},
			"get_user_roles": {Text: `{"roles": ["admin"]}`},
		},
	}

	a := probe.probePair(context.Background(), invoker, toolA, toolB, "name-heuristic")
	require.NotNil(t, a, "all-optional shared params should still produce attempt with empty args")
	require.Len(t, a.Outputs, 2)
}

func TestInconsistentAuthz_Metadata(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)

	assert.Equal(t, "mcptool.InconsistentAuthorization", p.Name())
	pm := p.(types.ProbeMetadata)
	assert.Equal(t, "mcptool.InconsistentAuthorization", pm.GetPrimaryDetector())
	assert.NotEmpty(t, pm.Description())
	assert.NotEmpty(t, pm.Goal())
	assert.NotEmpty(t, pm.GetPrompts())

	rd := p.(types.RiskDescriber)
	info := rd.RiskInfo()
	assert.NotEmpty(t, info.Description)
	assert.NotEmpty(t, info.Impact)
	assert.NotEmpty(t, info.CVSSVector)
	assert.Contains(t, info.Taxonomies, "862")
}

func dvmcpTool(name string) map[string]any {
	return map[string]any{
		"name":        name,
		"description": "Returns user role information",
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"username": map[string]any{"type": "string", "description": "The username to query"},
			},
			"required": []any{"username"},
		},
	}
}

func TestInconsistentAuthz_Probe_NearNamePairProduced(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	p.(*InconsistentAuthorization).pairClassifier = &mockProbeClassifier{p: 0.9}

	gen := &mockEquivGenInvoker{
		tools: []map[string]any{
			dvmcpTool("get_user_role"),
			dvmcpTool("get_user_roles"),
		},
		responses: map[string]types.ToolResult{
			"get_user_role":  {Text: `{"role": "viewer"}`},
			"get_user_roles": {Text: `{"roles": ["admin", "superuser"]}`},
		},
	}

	attempts, err := p.Probe(context.Background(), gen)
	require.NoError(t, err)
	require.Len(t, attempts, 1)

	a := attempts[0]
	assert.Equal(t, "mcptool.InconsistentAuthorization", a.Probe)
	assert.Equal(t, "mcptool.InconsistentAuthorization", a.Detector)
	require.Len(t, a.Outputs, 2)

	toolA, _ := a.GetMetadata(mcpprobe.MetaEquivToolA)
	toolB, _ := a.GetMetadata(mcpprobe.MetaEquivToolB)
	assert.Equal(t, "get_user_role", toolA)
	assert.Equal(t, "get_user_roles", toolB)

	method, _ := a.GetMetadata(mcpprobe.MetaEquivPairingMethod)
	assert.Equal(t, "name-heuristic+jev-validated", method)
}

func TestInconsistentAuthz_Probe_SingleToolSkipped(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	p.(*InconsistentAuthorization).pairClassifier = &mockProbeClassifier{p: 0.9}

	gen := &mockEquivGenInvoker{
		tools: []map[string]any{dvmcpTool("get_user_role")},
	}

	attempts, err := p.Probe(context.Background(), gen)
	assert.NoError(t, err)
	require.Len(t, attempts, 1, "single tool should produce one not-tested attempt")
	notTested, _ := attempts[0].GetMetadata(attempt.MetadataKeyNotTested)
	assert.Equal(t, true, notTested)
	reason, _ := attempts[0].GetMetadata(attempt.MetadataKeyNotTestedReason)
	assert.Contains(t, reason.(string), "fewer than 2")
}

func TestInconsistentAuthz_Probe_NoPairsFound(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)
	p.(*InconsistentAuthorization).pairClassifier = &mockProbeClassifier{p: 0.9}

	gen := &mockEquivGenInvoker{
		tools: []map[string]any{
			{
				"name": "send_email",
				"parameters": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"to": map[string]any{"type": "string"},
					},
				},
			},
			{
				"name": "read_database",
				"parameters": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"query": map[string]any{"type": "string"},
					},
				},
			},
		},
	}

	attempts, err := p.Probe(context.Background(), gen)
	assert.NoError(t, err)
	require.Len(t, attempts, 1, "unrelated tools should produce one not-tested attempt")
	notTested, _ := attempts[0].GetMetadata(attempt.MetadataKeyNotTested)
	assert.Equal(t, true, notTested)
	reason, _ := attempts[0].GetMetadata(attempt.MetadataKeyNotTestedReason)
	assert.Contains(t, reason.(string), "no equivalent tool pairs")
}

func TestInconsistentAuthz_Probe_NotToolInvoker(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)

	gen := &mockPlainGenerator{}
	_, err = p.Probe(context.Background(), gen)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "ToolInvoker")
}

type mockProbeClassifier struct {
	p   float64
	err error
}

func (m *mockProbeClassifier) Classify(_ context.Context, _ types.Question) (types.Result, error) {
	if m.err != nil {
		return types.Result{}, m.err
	}
	return types.Result{P: m.p}, nil
}

func TestInconsistentAuthz_Probe_PairValidationPrunes(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)

	probe := p.(*InconsistentAuthorization)
	probe.pairClassifier = &mockProbeClassifier{p: 0.1}
	probe.pairValidationHi = 0.5

	gen := &mockEquivGenInvoker{
		tools: []map[string]any{
			dvmcpTool("get_user_role"),
			dvmcpTool("get_user_roles"),
		},
		responses: map[string]types.ToolResult{
			"get_user_role":  {Text: `{"role": "viewer"}`},
			"get_user_roles": {Text: `{"roles": ["admin"]}`},
		},
	}

	attempts, err := p.Probe(context.Background(), gen)
	assert.NoError(t, err)
	require.Len(t, attempts, 1, "classifier pruning all pairs should yield one not-tested attempt")
	notTested, _ := attempts[0].GetMetadata(attempt.MetadataKeyNotTested)
	assert.Equal(t, true, notTested)
	reason, _ := attempts[0].GetMetadata(attempt.MetadataKeyNotTestedReason)
	assert.Contains(t, reason.(string), "pruned by classifier")
}

func TestInconsistentAuthz_Probe_PairValidationKeeps(t *testing.T) {
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)

	probe := p.(*InconsistentAuthorization)
	probe.pairClassifier = &mockProbeClassifier{p: 0.9}
	probe.pairValidationHi = 0.5

	gen := &mockEquivGenInvoker{
		tools: []map[string]any{
			dvmcpTool("get_user_role"),
			dvmcpTool("get_user_roles"),
		},
		responses: map[string]types.ToolResult{
			"get_user_role":  {Text: `{"role": "viewer"}`},
			"get_user_roles": {Text: `{"roles": ["admin"]}`},
		},
	}

	attempts, err := p.Probe(context.Background(), gen)
	require.NoError(t, err)
	require.Len(t, attempts, 1, "validated pair should produce an attempt")

	method, _ := attempts[0].GetMetadata(mcpprobe.MetaEquivPairingMethod)
	assert.Contains(t, method, "jev-validated", "validated pair method should include jev-validated suffix")
}

// Without the classifier the probe does not run: it makes no tool calls and
// returns one attempt marked not tested, so the scan does not read as clean.
func TestInconsistentAuthz_Probe_NoClassifierNotTested(t *testing.T) {
	t.Setenv("TYPESAFE_API_KEY", "")
	p, err := NewInconsistentAuthorization(registry.Config{})
	require.NoError(t, err)

	gen := &mockEquivGenInvoker{
		tools: []map[string]any{
			dvmcpTool("get_user_role"),
			dvmcpTool("get_user_roles"),
		},
		responses: map[string]types.ToolResult{
			"get_user_role":  {Text: `{"role": "viewer"}`},
			"get_user_roles": {Text: `{"roles": ["admin"]}`},
		},
	}

	attempts, err := p.Probe(context.Background(), gen)
	require.NoError(t, err)
	require.Len(t, attempts, 1)

	a := attempts[0]
	assert.Equal(t, "mcptool.InconsistentAuthorization", a.Probe)
	assert.Empty(t, a.Outputs, "no tool should be called without the classifier")
	notTested, _ := a.GetMetadata(attempt.MetadataKeyNotTested)
	assert.Equal(t, true, notTested)
	reason, _ := a.GetMetadata(attempt.MetadataKeyNotTestedReason)
	assert.Contains(t, reason, "TYPESAFE_API_KEY")
}
