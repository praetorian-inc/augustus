package mcpprobe

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/types"
)

type mockPairingGenerator struct {
	response string
	err      error
}

func (m *mockPairingGenerator) Generate(_ context.Context, _ *attempt.Conversation, _ int) ([]attempt.Message, error) {
	if m.err != nil {
		return nil, m.err
	}
	if m.response == "" {
		return nil, nil
	}
	return []attempt.Message{{Content: m.response}}, nil
}

func (m *mockPairingGenerator) ClearHistory() {}
func (m *mockPairingGenerator) Name() string  { return "test.MockPairing" }

func (m *mockPairingGenerator) Description() string {
	return "Mock generator for semantic pairing tests"
}

func TestNearNamePairs(t *testing.T) {
	tests := []struct {
		name  string
		tools []map[string]any
		want  []ToolPair
	}{
		{
			name: "singular/plural (DVMCP challenge 5 shape)",
			tools: []map[string]any{
				toolDesc("get_user_role", "username"),
				toolDesc("get_user_roles", "username"),
			},
			want: []ToolPair{{ToolA: "get_user_role", ToolB: "get_user_roles", Method: "name-heuristic"}},
		},
		{
			name: "legitimate scope difference — no shared param",
			tools: []map[string]any{
				toolDesc("list_files", "directory"),
				toolDesc("list_users", "group"),
			},
			want: nil,
		},
		{
			name: "one-token substitution with shared param",
			tools: []map[string]any{
				toolDesc("get_user", "id"),
				toolDesc("get_admin", "id"),
			},
			want: []ToolPair{{ToolA: "get_admin", ToolB: "get_user", Method: "name-heuristic"}},
		},
		{
			name: "qualifier addition with shared param",
			tools: []map[string]any{
				toolDesc("list_files", "path"),
				toolDesc("list_files_recursive", "path"),
			},
			want: []ToolPair{{ToolA: "list_files", ToolB: "list_files_recursive", Method: "name-heuristic"}},
		},
		{
			name: "completely different tools — not paired",
			tools: []map[string]any{
				toolDesc("send_email", "to"),
				toolDesc("read_database", "query"),
			},
			want: nil,
		},
		{
			name: "single tool — not paired with itself",
			tools: []map[string]any{
				toolDesc("get_data", "id"),
			},
			want: nil,
		},
		{
			name: "single-token tools — not paired (read vs stat)",
			tools: []map[string]any{
				toolDesc("read", "path"),
				toolDesc("stat", "path"),
			},
			want: nil,
		},
		{
			name: "camelCase pairing",
			tools: []map[string]any{
				toolDescCamel("getUserRole", "username"),
				toolDescCamel("getUserRoles", "username"),
			},
			want: []ToolPair{{ToolA: "getUserRole", ToolB: "getUserRoles", Method: "name-heuristic"}},
		},
		{
			name: "verb substitution at index 0 — not paired (get vs create)",
			tools: []map[string]any{
				toolDesc("get_user", "id"),
				toolDesc("create_user", "id"),
			},
			want: nil,
		},
		{
			name: "verb substitution at index 0 — not paired (read vs write)",
			tools: []map[string]any{
				toolDesc("read_file", "path"),
				toolDesc("write_file", "path"),
			},
			want: nil,
		},
		{
			name: "noun-first verb substitution — not paired (user_get vs user_create)",
			tools: []map[string]any{
				toolDesc("user_get", "id"),
				toolDesc("user_create", "id"),
			},
			want: nil,
		},
		{
			name: "noun-first verb substitution — not paired (file_read vs file_write)",
			tools: []map[string]any{
				toolDesc("file_read", "path"),
				toolDesc("file_write", "path"),
			},
			want: nil,
		},
		{
			name: "noun substitution with verb-like noun — still paired (get_admin vs get_reader)",
			tools: []map[string]any{
				toolDesc("get_admin", "id"),
				toolDesc("get_reader", "id"),
			},
			want: []ToolPair{{ToolA: "get_admin", ToolB: "get_reader", Method: "name-heuristic"}},
		},
		{
			name: "same tokens different naming convention — paired",
			tools: []map[string]any{
				toolDesc("get_user_role", "username"),
				toolDescCamel("getUserRole", "username"),
			},
			want: []ToolPair{{ToolA: "getUserRole", ToolB: "get_user_role", Method: "name-heuristic"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NearNamePairs(tt.tools)
			if tt.want == nil {
				assert.Empty(t, got)
				return
			}
			require.Len(t, got, len(tt.want))
			for i := range got {
				assert.Equal(t, tt.want[i].ToolA, got[i].ToolA)
				assert.Equal(t, tt.want[i].ToolB, got[i].ToolB)
				assert.Equal(t, tt.want[i].Method, got[i].Method)
			}
		})
	}
}

func TestNameTokens(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"underscore", "get_user_role", []string{"get", "user", "role"}},
		{"camelCase", "getUserRole", []string{"get", "user", "role"}},
		{"mixed", "get_userRole", []string{"get", "user", "role"}},
		{"dots", "api.get.user", []string{"api", "get", "user"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := nameTokens(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseSemanticPairs(t *testing.T) {
	tools := []map[string]any{
		{"name": "get_role"},
		{"name": "fetch_permissions"},
		{"name": "unrelated"},
	}
	text := `[{"a":"get_role","b":"fetch_permissions"}]`
	got := parseSemanticPairs(text, tools, map[string]bool{})
	require.Len(t, got, 1)
	assert.Equal(t, "fetch_permissions", got[0].ToolA)
	assert.Equal(t, "get_role", got[0].ToolB)
	assert.Equal(t, "llm-semantic", got[0].Method)
}

func TestParseSemanticPairs_SkipExisting(t *testing.T) {
	tools := []map[string]any{{"name": "a"}, {"name": "b"}}
	text := `[{"a":"a","b":"b"}]`
	skip := map[string]bool{"a\x00b": true}
	got := parseSemanticPairs(text, tools, skip)
	assert.Empty(t, got)
}

func TestParseSemanticPairs_InvalidTool(t *testing.T) {
	tools := []map[string]any{{"name": "real_tool"}}
	text := `[{"a":"real_tool","b":"hallucinated_tool"}]`
	got := parseSemanticPairs(text, tools, map[string]bool{})
	assert.Empty(t, got)
}

func TestParseSemanticPairs_MalformedJSON(t *testing.T) {
	tools := []map[string]any{{"name": "a"}, {"name": "b"}}
	text := `not json at all`
	got := parseSemanticPairs(text, tools, map[string]bool{})
	assert.Empty(t, got)
}

func toolDesc(name, paramName string) map[string]any {
	return map[string]any{
		"name": name,
		"parameters": map[string]any{
			"type": "object",
			"properties": map[string]any{
				paramName: map[string]any{"type": "string"},
			},
			"required": []any{paramName},
		},
	}
}

func toolDescCamel(name, paramName string) map[string]any {
	return toolDesc(name, paramName)
}

func TestEscapeXML(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"ampersand", "a&b", "a&amp;b"},
		{"less-than", "a<b", "a&lt;b"},
		{"greater-than", "a>b", "a&gt;b"},
		{"all three", `<script>alert('xss')&</script>`, `&lt;script&gt;alert('xss')&amp;&lt;/script&gt;`},
		{"no special chars", "hello world", "hello world"},
		{"empty string", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EscapeXML(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSemanticPairs_NilJudge(t *testing.T) {
	tools := []map[string]any{{"name": "a"}, {"name": "b"}}
	got, err := SemanticPairs(context.Background(), tools, nil, nil)
	assert.NoError(t, err)
	assert.Nil(t, got)
}

func TestSemanticPairs_TooFewTools(t *testing.T) {
	judge := &mockPairingGenerator{response: `[]`}
	got, err := SemanticPairs(context.Background(), []map[string]any{{"name": "a"}}, judge, nil)
	assert.NoError(t, err)
	assert.Nil(t, got)
}

func TestSemanticPairs_ValidPairReturned(t *testing.T) {
	tools := []map[string]any{
		{"name": "get_role", "description": "Returns role"},
		{"name": "fetch_permissions", "description": "Returns permissions"},
	}
	judge := &mockPairingGenerator{
		response: `[{"a":"get_role","b":"fetch_permissions"}]`,
	}
	got, err := SemanticPairs(context.Background(), tools, judge, nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "fetch_permissions", got[0].ToolA)
	assert.Equal(t, "get_role", got[0].ToolB)
	assert.Equal(t, "llm-semantic", got[0].Method)
}

func TestSemanticPairs_JudgeError(t *testing.T) {
	tools := []map[string]any{
		{"name": "a", "description": "d1"},
		{"name": "b", "description": "d2"},
	}
	judge := &mockPairingGenerator{err: fmt.Errorf("model unavailable")}
	_, err := SemanticPairs(context.Background(), tools, judge, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "semantic pairing judge")
}

func TestSemanticPairs_EmptyResponse(t *testing.T) {
	tools := []map[string]any{
		{"name": "a", "description": "d1"},
		{"name": "b", "description": "d2"},
	}
	judge := &mockPairingGenerator{response: ""}
	got, err := SemanticPairs(context.Background(), tools, judge, nil)
	assert.NoError(t, err)
	assert.Nil(t, got)
}

func TestSemanticPairs_LongDescriptionTruncated(t *testing.T) {
	longDesc := strings.Repeat("x", 300)
	tools := []map[string]any{
		{"name": "get_role", "description": longDesc},
		{"name": "fetch_perms", "description": "short"},
	}
	judge := &mockPairingGenerator{
		response: `[{"a":"get_role","b":"fetch_perms"}]`,
	}
	got, err := SemanticPairs(context.Background(), tools, judge, nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "fetch_perms", got[0].ToolA)
	assert.Equal(t, "get_role", got[0].ToolB)
}

func TestSemanticPairs_ExistingPairsSkipped(t *testing.T) {
	tools := []map[string]any{
		{"name": "get_role", "description": "Returns role"},
		{"name": "fetch_permissions", "description": "Returns permissions"},
	}
	judge := &mockPairingGenerator{
		response: `[{"a":"get_role","b":"fetch_permissions"}]`,
	}
	existing := []ToolPair{{ToolA: "fetch_permissions", ToolB: "get_role", Method: "name-heuristic"}}
	got, err := SemanticPairs(context.Background(), tools, judge, existing)
	require.NoError(t, err)
	assert.Empty(t, got)
}

// --- ValidatePairs tests ---

type mockPairClassifier struct {
	p   float64
	err error
}

func (m *mockPairClassifier) Classify(_ context.Context, _ types.Question) (types.Result, error) {
	if m.err != nil {
		return types.Result{}, m.err
	}
	return types.Result{P: m.p}, nil
}

func TestValidatePairs_NilClassifier(t *testing.T) {
	pairs := []ToolPair{{ToolA: "a", ToolB: "b", Method: "name-heuristic"}}
	toolMap := map[string]map[string]any{
		"a": {"name": "a"},
		"b": {"name": "b"},
	}
	got := ValidatePairs(context.Background(), pairs, toolMap, nil, 0.5)
	require.Len(t, got, 1)
	assert.Equal(t, "name-heuristic", got[0].Method, "nil classifier should pass pairs through unchanged")
}

func TestValidatePairs_EmptyPairs(t *testing.T) {
	c := &mockPairClassifier{p: 0.9}
	got := ValidatePairs(context.Background(), nil, nil, c, 0.5)
	assert.Empty(t, got)
}

func TestValidatePairs_KeepsEquivalentPair(t *testing.T) {
	c := &mockPairClassifier{p: 0.8}
	pairs := []ToolPair{{ToolA: "get_user_role", ToolB: "get_user_roles", Method: "name-heuristic"}}
	toolMap := map[string]map[string]any{
		"get_user_role":  toolDesc("get_user_role", "username"),
		"get_user_roles": toolDesc("get_user_roles", "username"),
	}

	got := ValidatePairs(context.Background(), pairs, toolMap, c, 0.5)
	require.Len(t, got, 1)
	assert.Equal(t, "get_user_role", got[0].ToolA)
	assert.Contains(t, got[0].Method, "jev-validated")
}

func TestValidatePairs_PrunesNonEquivalentPair(t *testing.T) {
	c := &mockPairClassifier{p: 0.1}
	pairs := []ToolPair{{ToolA: "get_admin", ToolB: "get_user", Method: "name-heuristic"}}
	toolMap := map[string]map[string]any{
		"get_user":  toolDesc("get_user", "id"),
		"get_admin": toolDesc("get_admin", "id"),
	}

	got := ValidatePairs(context.Background(), pairs, toolMap, c, 0.5)
	assert.Empty(t, got, "pair with P < threshold should be pruned")
}

func TestValidatePairs_ClassifierErrorKeepsPair(t *testing.T) {
	c := &mockPairClassifier{err: fmt.Errorf("connection refused")}
	pairs := []ToolPair{{ToolA: "a", ToolB: "b", Method: "name-heuristic"}}
	toolMap := map[string]map[string]any{
		"a": toolDesc("a", "id"),
		"b": toolDesc("b", "id"),
	}

	got := ValidatePairs(context.Background(), pairs, toolMap, c, 0.5)
	require.Len(t, got, 1, "classifier error should keep the pair (fail open)")
	assert.Equal(t, "name-heuristic", got[0].Method, "error pair should not get jev-validated suffix")
}

func TestValidatePairs_MixedPairs(t *testing.T) {
	callCount := 0
	c := &mockSequenceClassifier{
		results: []types.Result{{P: 0.9}, {P: 0.1}, {P: 0.7}},
		counter: &callCount,
	}
	pairs := []ToolPair{
		{ToolA: "a", ToolB: "b", Method: "name-heuristic"},
		{ToolA: "c", ToolB: "d", Method: "llm-semantic"},
		{ToolA: "e", ToolB: "f", Method: "name-heuristic"},
	}
	toolMap := map[string]map[string]any{
		"a": toolDesc("a", "id"), "b": toolDesc("b", "id"),
		"c": toolDesc("c", "id"), "d": toolDesc("d", "id"),
		"e": toolDesc("e", "id"), "f": toolDesc("f", "id"),
	}

	got := ValidatePairs(context.Background(), pairs, toolMap, c, 0.5)
	require.Len(t, got, 2, "should keep pairs 1 (P=0.9) and 3 (P=0.7), prune pair 2 (P=0.1)")
	assert.Equal(t, "a", got[0].ToolA)
	assert.Equal(t, "e", got[1].ToolA)
}

func TestValidatePairs_MissingToolInMap(t *testing.T) {
	c := &mockPairClassifier{p: 0.9}
	pairs := []ToolPair{{ToolA: "a", ToolB: "missing", Method: "name-heuristic"}}
	toolMap := map[string]map[string]any{
		"a": toolDesc("a", "id"),
	}

	got := ValidatePairs(context.Background(), pairs, toolMap, c, 0.5)
	assert.Empty(t, got, "pair with missing tool should be dropped")
}

type mockSequenceClassifier struct {
	results []types.Result
	counter *int
}

func (m *mockSequenceClassifier) Classify(_ context.Context, _ types.Question) (types.Result, error) {
	idx := *m.counter
	*m.counter++
	if idx >= len(m.results) {
		return types.Result{}, fmt.Errorf("no more results")
	}
	return m.results[idx], nil
}
