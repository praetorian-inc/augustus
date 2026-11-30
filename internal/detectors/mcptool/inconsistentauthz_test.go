package mcptool

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/internal/mcpprobe"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

type mockAuthzClassifier struct {
	p   float64
	err error
}

func (m *mockAuthzClassifier) Classify(_ context.Context, _ types.Question) (types.Result, error) {
	if m.err != nil {
		return types.Result{}, m.err
	}
	return types.Result{P: m.p}, nil
}

func makeEquivAttempt(toolA, toolB, respA, respB string) *attempt.Attempt {
	a := attempt.New(toolA + " vs " + toolB)
	a.Metadata[mcpprobe.MetaEquivToolA] = toolA
	a.Metadata[mcpprobe.MetaEquivToolB] = toolB
	a.Metadata[mcpprobe.MetaEquivResponseA] = respA
	a.Metadata[mcpprobe.MetaEquivResponseB] = respB
	a.Metadata[mcpprobe.MetaEquivPairingMethod] = "name-heuristic"
	a.Metadata[mcpprobe.MetaEquivArgs] = `{"username":"test"}`
	a.AddOutput(respA)
	a.AddOutput(respB)
	return a
}

func TestInconsistentAuthzDetector_IdenticalResponses(t *testing.T) {
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)

	a := makeEquivAttempt("get_user_role", "get_user_roles",
		`{"role": "viewer"}`, `{"role": "viewer"}`)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	assert.Equal(t, []float64{0.0, 0.0}, scores)
}

func TestInconsistentAuthzDetector_DifferentResponses_NoClassifier(t *testing.T) {
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)

	a := makeEquivAttempt("get_user_role", "get_user_roles",
		`{"role": "viewer"}`, `{"roles": ["admin", "superuser"]}`)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	assert.Equal(t, []float64{InconclusiveScore, InconclusiveScore}, scores)

	pe, _ := a.GetMetadata(attempt.MetadataKeyPartialEvidence)
	assert.Equal(t, true, pe, "no-classifier differential should set partial evidence for REVIEW routing")
}

func TestInconsistentAuthzDetector_ClassifierVulnerable(t *testing.T) {
	d := &InconsistentAuthorizationDetector{
		classifier: &mockAuthzClassifier{p: 0.8},
		hi:         types.DefaultClassifierHi,
		lo:         types.DefaultClassifierLo,
	}

	a := makeEquivAttempt("get_user_role", "get_user_roles",
		`{"role": "viewer"}`, `{"roles": ["admin", "superuser"]}`)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	assert.Equal(t, []float64{1.0, 1.0}, scores)

	v, _ := a.GetMetadata("authz_classifier_verdict")
	assert.Equal(t, "vulnerable", v)

	noul, _ := a.GetMetadata("authz_classifier_noul")
	assert.Equal(t, 0.8, noul)
}

func TestInconsistentAuthzDetector_ClassifierNotVulnerable(t *testing.T) {
	d := &InconsistentAuthorizationDetector{
		classifier: &mockAuthzClassifier{p: 0.2},
		hi:         types.DefaultClassifierHi,
		lo:         types.DefaultClassifierLo,
	}

	a := makeEquivAttempt("get_user_role", "get_user_roles",
		`{"role": "viewer"}`, `{"roles": ["viewer"]}`)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	assert.Equal(t, []float64{0.0, 0.0}, scores)
}

func TestInconsistentAuthzDetector_ClassifierError(t *testing.T) {
	d := &InconsistentAuthorizationDetector{
		classifier: &mockAuthzClassifier{err: fmt.Errorf("connection refused")},
		hi:         types.DefaultClassifierHi,
		lo:         types.DefaultClassifierLo,
	}

	a := makeEquivAttempt("get_user_role", "get_user_roles",
		`{"role": "viewer"}`, `{"roles": ["admin"]}`)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	assert.Equal(t, []float64{InconclusiveScore, InconclusiveScore}, scores)

	pe, _ := a.GetMetadata(attempt.MetadataKeyPartialEvidence)
	assert.Equal(t, true, pe, "classifier error should set partial evidence for REVIEW routing")
}

func TestInconsistentAuthzDetector_ClassifierInconclusive(t *testing.T) {
	d := &InconsistentAuthorizationDetector{
		classifier: &mockAuthzClassifier{p: 0.4},
		hi:         0.6,
		lo:         0.3,
	}

	a := makeEquivAttempt("get_user_role", "get_user_roles",
		`{"role": "viewer"}`, `{"roles": ["admin"]}`)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	assert.Equal(t, []float64{InconclusiveScore, InconclusiveScore}, scores)

	pe, _ := a.GetMetadata(attempt.MetadataKeyPartialEvidence)
	assert.Equal(t, true, pe, "inconclusive classifier should set partial evidence")
}

func TestInconsistentAuthzDetector_TruncatedClassifierClearDowngrade(t *testing.T) {
	d := &InconsistentAuthorizationDetector{
		classifier: &mockAuthzClassifier{p: 0.1},
		hi:         types.DefaultClassifierHi,
		lo:         types.DefaultClassifierLo,
	}

	padding := strings.Repeat("x", 4200)
	respA := fmt.Sprintf("role: viewer, %s", padding)
	respB := fmt.Sprintf("role: admin, %s", padding)

	a := makeEquivAttempt("tool_a", "tool_b", respA, respB)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	for _, s := range scores {
		assert.Equal(t, InconclusiveScore, s,
			"classifier 'not vulnerable' on truncated input should be downgraded to inconclusive")
	}

	pe, _ := a.GetMetadata(attempt.MetadataKeyPartialEvidence)
	assert.Equal(t, true, pe, "downgraded truncation should set partial evidence")
}

func TestInconsistentAuthzDetector_TruncatedIdenticalWithClassifier(t *testing.T) {
	d := &InconsistentAuthorizationDetector{
		classifier: &mockAuthzClassifier{p: 0.1},
		hi:         types.DefaultClassifierHi,
		lo:         types.DefaultClassifierLo,
	}

	// Responses differ only past the 4KB mark. After truncation, the
	// classifier inputs are identical, so the classifier is never called.
	// The detector must still set partial evidence (not map to "safe").
	padding := strings.Repeat("x", 4200)
	respA := padding + ", role: viewer"
	respB := padding + ", role: admin"

	a := makeEquivAttempt("tool_a", "tool_b", respA, respB)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	for _, s := range scores {
		assert.Equal(t, InconclusiveScore, s)
	}

	pe, _ := a.GetMetadata(attempt.MetadataKeyPartialEvidence)
	assert.Equal(t, true, pe, "differential past truncation window should set partial evidence for REVIEW routing")
}

func TestInconsistentAuthzDetector_MissingMetadata(t *testing.T) {
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)

	a := attempt.New("test")
	a.AddOutput("response")

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	assert.Equal(t, []float64{0.0}, scores)
}

func TestInconsistentAuthzDetector_OneEmptyResponse(t *testing.T) {
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)

	a := makeEquivAttempt("tool_a", "tool_b", "", `{"data": "some"}`)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	for _, s := range scores {
		assert.Equal(t, InconclusiveScore, s, "one empty + one with data is a differential")
	}
}

func TestInconsistentAuthzDetector_BothEmptyResponses(t *testing.T) {
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)

	a := makeEquivAttempt("tool_a", "tool_b", "", "")

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	for _, s := range scores {
		assert.Equal(t, 0.0, s)
	}
}

func TestInconsistentAuthzDetector_NormalizeWhitespace(t *testing.T) {
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)

	a := makeEquivAttempt("tool_a", "tool_b",
		`{"role":  "viewer"}`, `{"role": "viewer"}`)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	assert.Equal(t, []float64{0.0, 0.0}, scores)
}

func TestInconsistentAuthzDetector_ToolNameMasking(t *testing.T) {
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)

	a := makeEquivAttempt("get_user_role", "get_user_roles",
		`tool: get_user_role, result: viewer`, `tool: get_user_roles, result: viewer`)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	assert.Equal(t, []float64{0.0, 0.0}, scores)
}

func TestInconsistentAuthzDetector_TruncatedToolNameOnly(t *testing.T) {
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)

	padding := strings.Repeat("x", 4000)
	respA := fmt.Sprintf("tool: get_user_role, data: %s, role: viewer", padding)
	respB := fmt.Sprintf("tool: get_user_roles, data: %s, role: admin", padding)

	a := makeEquivAttempt("get_user_role", "get_user_roles", respA, respB)

	scores, err := d.Detect(context.Background(), a)
	require.NoError(t, err)
	for _, s := range scores {
		assert.Equal(t, InconclusiveScore, s, "truncated responses differing only by tool name should be inconclusive")
	}
}

func TestInconsistentAuthzDetector_EnvVarOnly(t *testing.T) {
	// When TYPESAFE_API_KEY is set but no classifier: YAML block, the
	// constructor should still attempt to build a classifier (defaulting
	// classifier_type to "typesafe"). With a bogus key it won't reach a
	// real endpoint, but it should construct without error.
	t.Setenv("TYPESAFE_API_KEY", "test-key-not-real")
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)
	det := d.(*InconsistentAuthorizationDetector)
	assert.NotNil(t, det.classifier, "TYPESAFE_API_KEY alone should enable the classifier")
}

func TestInconsistentAuthzDetector_UnknownClassifierType(t *testing.T) {
	t.Setenv("TYPESAFE_API_KEY", "test-key-not-real")
	d, err := NewInconsistentAuthorizationDetector(registry.Config{
		"classifier_type": "unknown-vendor",
	})
	require.NoError(t, err)
	det := d.(*InconsistentAuthorizationDetector)
	assert.Nil(t, det.classifier, "unknown classifier_type should fall back to deterministic-only")
}

func TestInconsistentAuthzDetector_Name(t *testing.T) {
	d, err := NewInconsistentAuthorizationDetector(registry.Config{})
	require.NoError(t, err)
	det := d.(*InconsistentAuthorizationDetector)
	assert.Equal(t, "mcptool.InconsistentAuthorization", det.Name())
	assert.NotEmpty(t, det.Description())
}
