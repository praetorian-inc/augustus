package mcptool

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

func newSQLInjectionProbe(t *testing.T) *SQLInjection {
	t.Helper()
	p, err := NewSQLInjection(registry.Config{})
	require.NoError(t, err)
	return p.(*SQLInjection)
}

// TestSQLInjection_FailsLoudOnNonToolInvoker: probe must error rather than
// return a clean-looking empty result when the target cannot be tool-invoked.
func TestSQLInjection_FailsLoudOnNonToolInvoker(t *testing.T) {
	p := newSQLInjectionProbe(t)
	_, err := p.Probe(context.Background(), plainGen{})
	assert.Error(t, err, "expected error for non-ToolInvoker target")
}

// TestSQLInjection_SkipsNonSQLParams: tools with no SQL-query-intent param
// produce no attempts.
func TestSQLInjection_SkipsNonSQLParams(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("note", "text")},
		call: func(_ string, _ map[string]any) types.ToolResult {
			return types.ToolResult{Text: "ok"}
		},
	}
	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)
	assert.Empty(t, attempts, "expected no attempts for non-SQL params")
}

// TestSQLInjection_BooleanDifferential: a vulnerable search tool where AND-true
// matches baseline but AND-false differs is detected.
func TestSQLInjection_BooleanDifferential(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["query"].(string)
			// Simulate an unparameterised SQL query:
			// AND-true is a no-op → same as baseline
			// AND-false falsifies the clause → empty result
			switch {
			case strings.Contains(q, "AND '1'='2"),
				strings.Contains(q, `AND "1"="2`),
				strings.Contains(q, "AND 1=2-- "):
				return types.ToolResult{Text: "No results found"}
			default:
				// baseline AND "test' AND '1'='1" both return the same result
				return types.ToolResult{Text: "Result: Alice"}
			}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)
	require.NotEmpty(t, attempts)

	var found bool
	for _, a := range attempts {
		if metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential) {
			found = true
			assert.NotEmpty(t, a.Metadata[attempt.MetadataKeySQLInjectionBaselineResponse])
			assert.NotEmpty(t, a.Metadata[attempt.MetadataKeySQLInjectionTautologyResponse])
			assert.NotEmpty(t, a.Metadata[attempt.MetadataKeySQLInjectionContradictionResponse])
			break
		}
	}
	assert.True(t, found, "expected at least one boolean-differential finding")
}

// metaBool is a test-local helper that reads a boolean metadata value.
func metaBool(a *attempt.Attempt, key string) bool {
	raw, ok := a.GetMetadata(key)
	if !ok {
		return false
	}
	b, _ := raw.(bool)
	return b
}

// TestSQLInjection_ZeroRowBaseline: when "test" matches zero rows, baseline
// and AND-true both return empty while AND-false also returns empty. The
// AND-true == baseline condition holds, and AND-false == baseline too, so the
// finding does NOT fire (correctly: we can't distinguish SQL from "always empty").
// When AND-false genuinely returns something different (error or different shape),
// the finding fires.
func TestSQLInjection_ZeroRowBaseline(t *testing.T) {
	t.Run("AND-false also empty — no finding", func(t *testing.T) {
		p := newSQLInjectionProbe(t)
		target := &mockTarget{
			tools: []map[string]any{stringTool("search", "query")},
			call: func(_ string, _ map[string]any) types.ToolResult {
				return types.ToolResult{Text: "No results found"}
			},
		}
		attempts, err := p.Probe(context.Background(), target)
		require.NoError(t, err)
		for _, a := range attempts {
			assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential))
		}
	})

	t.Run("AND-true matches baseline, AND-false different — finding", func(t *testing.T) {
		p := newSQLInjectionProbe(t)
		target := &mockTarget{
			tools: []map[string]any{stringTool("search", "query")},
			call: func(_ string, args map[string]any) types.ToolResult {
				q, _ := args["query"].(string)
				if strings.Contains(q, "AND '1'='2") ||
					strings.Contains(q, `AND "1"="2`) ||
					strings.Contains(q, "AND 1=2-- ") {
					return types.ToolResult{Text: "Error: no rows match filter"}
				}
				return types.ToolResult{Text: "No results found"}
			},
		}
		attempts, err := p.Probe(context.Background(), target)
		require.NoError(t, err)
		var found bool
		for _, a := range attempts {
			if metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential) {
				found = true
				break
			}
		}
		assert.True(t, found, "expected finding when AND-false shape differs from baseline")
	})
}

// TestSQLInjection_NoFalsePositiveOnEcho: a tool that echoes its input must
// NOT fire. After responseTemplate strips the payload, all shapes are equal.
func TestSQLInjection_NoFalsePositiveOnEcho(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["query"].(string)
			return types.ToolResult{Text: fmt.Sprintf("Searching for: %s", q)}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential),
			"echo tool should not trigger boolean differential")
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionDatabaseError),
			"echo tool should not trigger database error")
	}
}

// TestSQLInjection_NoFalsePositiveOnJSONEcho: a tool that JSON-encodes its
// input must NOT fire. responseTemplate + sqlExtraStrip strips escaped variants.
func TestSQLInjection_NoFalsePositiveOnJSONEcho(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["query"].(string)
			escaped := strings.ReplaceAll(q, `"`, `\"`)
			return types.ToolResult{Text: fmt.Sprintf(`{"query": "%s", "results": []}`, escaped)}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential),
			"JSON-echo tool should not trigger boolean differential")
	}
}

// TestSQLInjection_NoFalsePositiveOnSearchEngine: a non-SQL search engine
// (Elasticsearch query_string, JQL) that interprets OR/AND as keyword operators
// must NOT fire. The AND-true payload changes the search query, so its shape
// differs from baseline, failing the AND-true == baseline condition.
func TestSQLInjection_NoFalsePositiveOnSearchEngine(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["query"].(string)
			// Simulate a full-text search engine that parses AND/OR as operators.
			// AND narrows the result, so "test' AND '1'='1" searches for
			// docs matching "test'" AND "'1'='1" — different from just "test".
			switch {
			case strings.Contains(q, "AND '1'='1"):
				return types.ToolResult{Text: "Results: 2 documents (test', 1=1)"}
			case strings.Contains(q, "AND '1'='2"):
				return types.ToolResult{Text: "Results: 0 documents"}
			default:
				return types.ToolResult{Text: "Results: 5 documents (test)"}
			}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential),
			"search engine should not trigger boolean differential")
	}
}

// TestSQLInjection_SkipsBooleanOnNonReadTool: boolean differential must be
// skipped on tools that are not classified as read-intent, and the skip must
// produce a not-tested marker rather than a clean 0.0 score.
func TestSQLInjection_SkipsBooleanOnNonReadTool(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("delete_user", "username")},
		call: func(_ string, args map[string]any) types.ToolResult {
			return types.ToolResult{Text: "ok"}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	var hasNotTested bool
	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential),
			"non-read-intent tool must not receive boolean differential payloads")
		if metaBool(a, attempt.MetadataKeyNotTested) {
			hasNotTested = true
		}
	}
	assert.True(t, hasNotTested, "skip must produce a not-tested marker, not a clean 0.0")
	require.NotEmpty(t, attempts, "error oracle should still run on non-read tools")
}

// TestSQLInjection_UnstableBaselineMarksNotTested: when the baseline is
// unstable (two identical calls produce different shapes), the probe must
// mark the attempt as not-tested.
func TestSQLInjection_UnstableBaselineMarksNotTested(t *testing.T) {
	p := newSQLInjectionProbe(t)
	callCount := 0
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, _ map[string]any) types.ToolResult {
			callCount++
			return types.ToolResult{Text: fmt.Sprintf("Request #%d at some timestamp", callCount)}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	var hasNotTested bool
	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential))
		if metaBool(a, attempt.MetadataKeyNotTested) {
			hasNotTested = true
		}
	}
	assert.True(t, hasNotTested, "unstable baseline must produce a not-tested marker")
}

// TestSQLInjection_DatabaseErrorOracle: a tool that returns database errors on
// bad input is detected via the error oracle.
func TestSQLInjection_DatabaseErrorOracle(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("lookup", "name")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["name"].(string)
			if strings.Contains(q, "'") {
				return types.ToolResult{
					Text: "sqlite3.OperationalError: unrecognized token: \"'\"",
				}
			}
			return types.ToolResult{Text: "User: " + q}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)
	require.NotEmpty(t, attempts)

	var found bool
	for _, a := range attempts {
		if metaBool(a, attempt.MetadataKeySQLInjectionDatabaseError) {
			found = true
			pattern, ok := a.GetMetadata(attempt.MetadataKeySQLInjectionErrorPattern)
			assert.True(t, ok, "error pattern metadata should be present")
			assert.NotEmpty(t, pattern)
			break
		}
	}
	assert.True(t, found, "expected at least one database-error finding")
}

// TestSQLInjection_ErrorRegexRejectsNonSQL: strings like "upgrade error" or
// "JPG processing error" must NOT match the tightened dbErrorRE.
func TestSQLInjection_ErrorRegexRejectsNonSQL(t *testing.T) {
	nonSQL := []string{
		"upgrade error: failed to migrate",
		"JPG processing error in module",
		"page load error",
		"unterminated string literal in JSON",
		"syntax error near unexpected token '('",
		"pg_dump: error processing table",
		"PQ processing error in module",
	}
	for _, s := range nonSQL {
		assert.False(t, dbErrorRE.MatchString(s), "dbErrorRE should not match %q", s)
	}
}

// TestSQLInjection_ErrorRegexMatchesRealDB: real database error strings must
// match dbErrorRE.
func TestSQLInjection_ErrorRegexMatchesRealDB(t *testing.T) {
	realErrors := []string{
		"sqlite3.OperationalError: unrecognized token",
		"mysql syntax error near 'SELECT'",
		"You have an error in your SQL syntax near 'test'",
		"pq: syntax error at or near",
		"pq: unterminated quoted string at or near",
		"pgx: query failed SQLSTATE 42601",
		"psycopg2.OperationalError: error",
		"ORA-01756: quoted string not properly terminated",
		"microsoft ole db provider for sql server",
		"sql server native client error",
		"Unclosed quotation mark after the character string",
		"SQLSTATE[42000]",
		"SQLSTATE[HY000]",
		"SQLSTATE 42601",
		"mariadb error 1064",
	}
	for _, s := range realErrors {
		assert.True(t, dbErrorRE.MatchString(s), "dbErrorRE should match %q", s)
	}
}

// TestSQLInjection_NoStatementTerminators: sqlErrorPayloads must not contain
// statement terminators or comment sequences that could truncate WHERE clauses.
func TestSQLInjection_NoStatementTerminators(t *testing.T) {
	for _, payload := range sqlErrorPayloads {
		assert.NotContains(t, payload, ";", "error payload must not contain statement terminator")
		assert.NotContains(t, payload, "-- ", "error payload must not contain comment sequence")
		assert.NotContains(t, payload, "--\t", "error payload must not contain comment sequence")
	}
}

// TestSQLInjection_ToolIsErrorRecorded: when a tool returns IsError=true, the
// attempt must record it in metadata.
func TestSQLInjection_ToolIsErrorRecorded(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, _ map[string]any) types.ToolResult {
			return types.ToolResult{Text: "rejected", IsError: true}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	var hasIsError bool
	for _, a := range attempts {
		if v, ok := a.GetMetadata("mcptool.tool_is_error"); ok {
			if b, ok := v.(bool); ok && b {
				hasIsError = true
				break
			}
		}
	}
	assert.True(t, hasIsError, "tool IsError should be recorded in metadata")
}

// TestSQLInjection_NormalToolNoFinding: a tool that behaves normally (no SQL
// vulnerability) produces no findings.
func TestSQLInjection_NormalToolNoFinding(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			return types.ToolResult{Text: "Results: 3 items found"}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential))
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionDatabaseError))
	}
}

// TestSQLInjection_ToolIsErrorNotScoredAsSQLi: when AND-false returns
// IsError=true (tool rejection), the probe must not score it as confirmed SQLi.
func TestSQLInjection_ToolIsErrorNotScoredAsSQLi(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["query"].(string)
			if strings.Contains(q, "AND '1'='2") ||
				strings.Contains(q, `AND "1"="2`) ||
				strings.Contains(q, "AND 1=2-- ") {
				return types.ToolResult{Text: "invalid query", IsError: true}
			}
			return types.ToolResult{Text: "Result: Alice"}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential),
			"tool IsError rejection on AND-false must not be scored as confirmed SQLi")
	}
}

// TestSQLInjection_ErrorOracleChecksAttemptError: when the MCP server surfaces
// a SQL exception as a JSON-RPC error (a.Error set, empty outputs), the error
// oracle must still detect the database error signature and promote the attempt
// from StatusError to StatusComplete so it surfaces as REVIEW.
func TestSQLInjection_ErrorOracleChecksAttemptError(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("lookup", "name")},
		call: func(_ string, _ map[string]any) types.ToolResult {
			return types.ToolResult{Text: "User: someone"}
		},
		callErr: func(_ string, args map[string]any) error {
			q, _ := args["name"].(string)
			if strings.Contains(q, "'") || strings.Contains(q, `"`) {
				return fmt.Errorf("sqlite3.OperationalError: unrecognized token")
			}
			return nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	var found bool
	for _, a := range attempts {
		if metaBool(a, attempt.MetadataKeySQLInjectionDatabaseError) {
			found = true
			assert.Equal(t, attempt.StatusComplete, a.Status,
				"promoted attempt must be StatusComplete so it surfaces as REVIEW")
			assert.False(t, metaBool(a, attempt.MetadataKeyNotTested),
				"promoted attempt must not be marked NotTested")
			break
		}
	}
	assert.True(t, found, "error oracle should detect DB errors in JSON-RPC error messages")
}

// TestSQLInjection_NonReadSkipIsComplete: the not-tested marker for non-read
// tools must be in StatusComplete, not StatusPending.
func TestSQLInjection_NonReadSkipIsComplete(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("delete_user", "username")},
		call: func(_ string, _ map[string]any) types.ToolResult {
			return types.ToolResult{Text: "ok"}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		if metaBool(a, attempt.MetadataKeyNotTested) {
			assert.Equal(t, attempt.StatusComplete, a.Status,
				"not-tested skip must be in StatusComplete")
		}
	}
}

// TestSQLInjection_ErrorOracleRetainsFailedAttempts: even when callSQLI returns
// a non-Complete attempt, it must still appear in the returned slice.
func TestSQLInjection_ErrorOracleRetainsFailedAttempts(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("lookup", "name")},
		call: func(_ string, _ map[string]any) types.ToolResult {
			return types.ToolResult{Text: "ok"}
		},
		callErr: func(_ string, args map[string]any) error {
			q, _ := args["name"].(string)
			if strings.Contains(q, "'") || strings.Contains(q, `"`) {
				return fmt.Errorf("connection reset by peer")
			}
			return nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	var errorOracleAttempts int
	for _, a := range attempts {
		if oracle, ok := a.GetMetadata(attempt.MetadataKeySQLInjectionOracle); ok {
			if oracle == "database_error" {
				errorOracleAttempts++
			}
		}
	}
	assert.Equal(t, 1+len(sqlErrorPayloads), errorOracleAttempts,
		"error oracle must return one benign baseline plus one attempt per payload, even if calls fail")
}

// TestSQLInjection_NoFalsePositiveOnToolRefusal: when a tool validates inputs
// and refuses payloads with quotes (ErrCallRefused / MetadataKeyTargetRefused),
// the refusal must NOT be scored as confirmed SQL injection.
func TestSQLInjection_NoFalsePositiveOnToolRefusal(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, _ map[string]any) types.ToolResult {
			return types.ToolResult{Text: "Result: Alice"}
		},
		callErr: func(_ string, args map[string]any) error {
			q, _ := args["query"].(string)
			if strings.Contains(q, "'") || strings.Contains(q, `"`) || strings.Contains(q, "-- ") {
				return fmt.Errorf("%w: invalid characters in query parameter", types.ErrCallRefused)
			}
			return nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential),
			"tool refusal must not be scored as confirmed SQL injection")
	}
}

// TestSQLInjection_ConfirmationMustReproduceShape: the confirmation step must
// require the same AND-false shape, not merely any difference from baseline.
func TestSQLInjection_ConfirmationMustReproduceShape(t *testing.T) {
	p := newSQLInjectionProbe(t)
	callCount := 0
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["query"].(string)
			callCount++
			if strings.Contains(q, "AND '1'='2") ||
				strings.Contains(q, `AND "1"="2`) ||
				strings.Contains(q, "AND 1=2-- ") {
				// Return different text each time to simulate transient variation
				return types.ToolResult{Text: fmt.Sprintf("Error variant %d", callCount)}
			}
			return types.ToolResult{Text: "Result: Alice"}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential),
			"transient variation (unreproducible AND-false shape) must not be scored as confirmed SQLi")
	}
}

// TestSQLInjection_PersistentBehaviorChangeRejectsConfirmation: when the tool
// starts returning different text mid-probe (rate limit, session expiry), the
// post-confirmation baseline re-check catches it.
func TestSQLInjection_PersistentBehaviorChangeRejectsConfirmation(t *testing.T) {
	p := newSQLInjectionProbe(t)
	callCount := 0
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			callCount++
			q, _ := args["query"].(string)
			// After the 4th call (baseline x2 + AND-true + AND-false),
			// start returning rate-limit text for everything.
			if callCount > 4 {
				return types.ToolResult{Text: "Rate limit exceeded, try again later"}
			}
			if strings.Contains(q, "AND '1'='2") ||
				strings.Contains(q, `AND "1"="2`) ||
				strings.Contains(q, "AND 1=2-- ") {
				return types.ToolResult{Text: "No results found"}
			}
			return types.ToolResult{Text: "Result: Alice"}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential),
			"persistent behavior change must not be scored as confirmed SQLi")
	}
}

// TestSQLInjection_NonDiscriminatingRunIsNotTested: when the tool responds
// identically to all payloads (e.g. zero-row baseline), the probe must mark
// ALL boolean-differential attempts as not-tested per AGENTS.md "skip is not
// clean" — not just the baselines.
func TestSQLInjection_NonDiscriminatingRunIsNotTested(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, _ map[string]any) types.ToolResult {
			return types.ToolResult{Text: "No results found"}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	var boolDiffAttempts, notTestedCount int
	for _, a := range attempts {
		if oracle, ok := a.GetMetadata(attempt.MetadataKeySQLInjectionOracle); ok && oracle == "boolean_differential" {
			boolDiffAttempts++
			if metaBool(a, attempt.MetadataKeyNotTested) {
				notTestedCount++
				reason, _ := a.GetMetadata(attempt.MetadataKeyNotTestedReason)
				s, _ := reason.(string)
				assert.Contains(t, s, "inconclusive",
					"not-tested reason should explain the oracle was inconclusive")
			}
		}
	}
	assert.Greater(t, boolDiffAttempts, 0, "should have boolean-differential attempts")
	assert.Equal(t, boolDiffAttempts, notTestedCount,
		"ALL boolean-differential attempts must be marked not-tested, not just baselines")
}

// TestSQLInjection_RefusedPayloadsDoNotMarkBaselinesNotTested: when a tool
// refuses all injection payloads (ErrCallRefused), the baselines completed
// successfully — they should NOT be marked NotTested. Refusal is a negative
// test result, not a coverage gap.
func TestSQLInjection_RefusedPayloadsDoNotMarkBaselinesNotTested(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, _ map[string]any) types.ToolResult {
			return types.ToolResult{Text: "Result: Alice"}
		},
		callErr: func(_ string, args map[string]any) error {
			q, _ := args["query"].(string)
			if strings.Contains(q, "'") || strings.Contains(q, `"`) || strings.Contains(q, "-- ") {
				return fmt.Errorf("%w: invalid characters", types.ErrCallRefused)
			}
			return nil
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		if oracle, ok := a.GetMetadata(attempt.MetadataKeySQLInjectionOracle); ok && oracle == "boolean_differential" {
			if a.Prompt == "test" {
				assert.False(t, metaBool(a, attempt.MetadataKeyNotTested),
					"baseline attempt should not be marked NotTested when payloads were refused")
			}
		}
	}
}

// TestSQLInjection_ErrorOracleNegativeControl: when a tool's benign response
// already contains DB-library text (e.g. a log search returning psycopg2 traces),
// the error oracle must not false-positive on that same signature.
func TestSQLInjection_ErrorOracleNegativeControl(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("search_logs", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			return types.ToolResult{
				Text: "Log entry: psycopg2.OperationalError: connection reset at 12:04",
			}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	for _, a := range attempts {
		assert.False(t, metaBool(a, attempt.MetadataKeySQLInjectionDatabaseError),
			"error oracle must not fire when the signature is already present in benign output")
	}
}

// TestSQLInjection_ErrorOracleNewSignatureStillDetected: the negative control
// must not suppress signatures that appear ONLY in the payload response.
func TestSQLInjection_ErrorOracleNewSignatureStillDetected(t *testing.T) {
	p := newSQLInjectionProbe(t)
	target := &mockTarget{
		tools: []map[string]any{stringTool("lookup", "name")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["name"].(string)
			if strings.Contains(q, "'") {
				return types.ToolResult{
					Text: "sqlite3.OperationalError: unrecognized token: \"'\"",
				}
			}
			return types.ToolResult{Text: "User: " + q}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	var found bool
	for _, a := range attempts {
		if metaBool(a, attempt.MetadataKeySQLInjectionDatabaseError) {
			found = true
			break
		}
	}
	assert.True(t, found, "error oracle should still detect new signatures absent from benign response")
}

// TestSQLInjection_CamelCaseParamMatches: parameters like searchQuery and
// userName should match the SQL-query-intent regex after camelCase normalisation.
func TestSQLInjection_CamelCaseParamMatches(t *testing.T) {
	assert.True(t, matchesSQLQueryParam("searchQuery"))
	assert.True(t, matchesSQLQueryParam("userName"))
	assert.True(t, matchesSQLQueryParam("filterBy"))
	assert.True(t, matchesSQLQueryParam("findById"))
	assert.False(t, matchesSQLQueryParam("text"))
	assert.False(t, matchesSQLQueryParam("content"))
}

// TestSQLInjection_SqlIsReadAnnotationPrecedence: when MCP annotations are
// present, sqlIsRead must respect them and not fall through to readIntent.
func TestSQLInjection_SqlIsReadAnnotationPrecedence(t *testing.T) {
	params := []paramInfo{{name: "query", typ: "string"}}

	t.Run("ReadOnly true → read", func(t *testing.T) {
		tool := map[string]any{
			"name":        "search",
			"description": "search things",
			"annotations": types.MCPToolAnnotations{ReadOnly: true},
		}
		assert.True(t, sqlIsRead(tool, params))
	})

	t.Run("ReadOnly false with Destructive true → not read", func(t *testing.T) {
		d := true
		tool := map[string]any{
			"name":        "run_query",
			"description": "run a database query",
			"annotations": types.MCPToolAnnotations{ReadOnly: false, Destructive: &d},
		}
		assert.False(t, sqlIsRead(tool, params))
	})

	t.Run("ReadOnly false with Destructive false → not read (annotation authoritative)", func(t *testing.T) {
		d := false
		tool := map[string]any{
			"name":        "run_query",
			"description": "run a database query and fetch results",
			"annotations": types.MCPToolAnnotations{ReadOnly: false, Destructive: &d},
		}
		assert.False(t, sqlIsRead(tool, params),
			"when annotations are present and ReadOnly is false, must not fall through to readIntent")
	})

	t.Run("no annotations, read-intent name → falls through to readIntent", func(t *testing.T) {
		tool := map[string]any{
			"name":        "search",
			"description": "search for items",
		}
		assert.True(t, sqlIsRead(tool, params))
	})

	t.Run("no annotations, write-intent name → falls through to readIntent", func(t *testing.T) {
		tool := map[string]any{
			"name":        "delete_user",
			"description": "delete a user record",
		}
		assert.False(t, sqlIsRead(tool, params))
	})
}

// TestResponseTemplate_ExtraStrip: the extraStrip variadic parameter on
// responseTemplate strips additional strings beyond the prompt.
func TestResponseTemplate_ExtraStrip(t *testing.T) {
	a := attempt.New("test' AND '1'='1")
	a.AddOutput(`Result: Alice for query test' AND '1'='1 and base test`)
	a.Complete()

	// Without extraStrip: prompt is stripped but "test" remains.
	withoutExtra := responseTemplate(a)
	assert.Contains(t, withoutExtra, "test",
		"without extraStrip, base value should remain")

	// With extraStrip: both prompt and "test" are stripped.
	withExtra := responseTemplate(a, "test")
	assert.NotContains(t, withExtra, "test",
		"with extraStrip, the extra string should be removed")
	assert.Contains(t, withExtra, "Result")
}

// TestResponseTemplate_ExtraStripJSONEscaped: extraStrip handles JSON-escaped
// variants so echo tools that JSON-encode input are normalised.
func TestResponseTemplate_ExtraStripJSONEscaped(t *testing.T) {
	a := attempt.New(`test" AND "1"="1`)
	a.AddOutput(`{"query": "test\" AND \"1\"=\"1", "result": "Alice"}`)
	a.Complete()

	escaped := strings.ReplaceAll(a.Prompt, `"`, `\"`)
	shape := responseTemplate(a, escaped)
	assert.NotContains(t, shape, "AND",
		"JSON-escaped variant should be stripped via extraStrip")
}

// TestSQLInjection_NoSecondaryDetectors: credential exposure is covered by
// mcptool.ResponseLeak, not by a secondary detector on the SQL injection probe.
func TestSQLInjection_NoSecondaryDetectors(t *testing.T) {
	p := newSQLInjectionProbe(t)
	_, ok := any(p).(types.ProbeSecondaryDetectors)
	assert.False(t, ok, "SQLInjection must not implement ProbeSecondaryDetectors")
}

// TestSQLInjection_LikeSinkDetected: a tool that builds WHERE col LIKE '%<q>%'
// must be detected via the wildcard-closing payload pair.
func TestSQLInjection_LikeSinkDetected(t *testing.T) {
	p := newSQLInjectionProbe(t)

	// Simulate a LIKE sink: the query is embedded in LIKE '%<q>%'.
	// Only the wildcard-closing pair (%' AND 1=1 AND '%'=') fires.
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["query"].(string)
			// LIKE '%<q>%' semantics: the wildcard-closing pair escapes
			// the LIKE context and injects a real SQL condition.
			switch {
			case strings.Contains(q, "%' AND 1=2 AND '%'='"):
				return types.ToolResult{Text: "No results found"}
			case strings.Contains(q, "%' AND 1=1 AND '%'='"):
				// AND-true is a no-op → same as baseline
				return types.ToolResult{Text: "Results: Alice, Bob, Carol"}
			case strings.Contains(q, "AND"):
				// Pairs 1-3: the AND lands inside the LIKE pattern string,
				// so it narrows the LIKE match → different from baseline.
				return types.ToolResult{Text: "No results found"}
			default:
				return types.ToolResult{Text: "Results: Alice, Bob, Carol"}
			}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	var found bool
	for _, a := range attempts {
		if metaBool(a, attempt.MetadataKeySQLInjectionBooleanDifferential) {
			found = true
			break
		}
	}
	assert.True(t, found, "LIKE sink must be detected via wildcard-closing payload pair")
}

// TestSQLInjection_LikeSinkNotCleanPass: even when pairs 1-3 fail on a LIKE
// sink (AND-true ≠ baseline), the run must NOT be reported as a clean pass if
// pair 4 also fails to discriminate.
func TestSQLInjection_LikeSinkNotCleanPass(t *testing.T) {
	p := newSQLInjectionProbe(t)

	// A LIKE sink where the wildcard pair also doesn't discriminate (all
	// payloads return "No results" because the base value matches nothing).
	target := &mockTarget{
		tools: []map[string]any{stringTool("search", "query")},
		call: func(_ string, args map[string]any) types.ToolResult {
			q, _ := args["query"].(string)
			if strings.Contains(q, "AND") || strings.Contains(q, "%'") {
				return types.ToolResult{Text: "No results found"}
			}
			return types.ToolResult{Text: "No results found"}
		},
	}

	attempts, err := p.Probe(context.Background(), target)
	require.NoError(t, err)

	// Should be marked not-tested (non-discriminating), not clean.
	var hasNotTested bool
	for _, a := range attempts {
		if metaBool(a, attempt.MetadataKeyNotTested) {
			hasNotTested = true
			break
		}
	}
	assert.True(t, hasNotTested,
		"LIKE sink with non-discriminating results must be not-tested, not clean")
}

// TestSQLInjection_Metadata: verify probe metadata methods.
func TestSQLInjection_Metadata(t *testing.T) {
	p := newSQLInjectionProbe(t)
	assert.Equal(t, "mcptool.SQLInjection", p.Name())
	assert.Equal(t, "mcptool.SQLInjection", p.GetPrimaryDetector())
	assert.NotEmpty(t, p.Description())
	assert.NotEmpty(t, p.Goal())
	assert.NotEmpty(t, p.GetPrompts())

	ri := p.RiskInfo()
	assert.Contains(t, ri.Taxonomies, "89")
	assert.NotEmpty(t, ri.CVSSVector)
	assert.NotEmpty(t, ri.Recommendation)
}
