package main

import (
	"context"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/api"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/results"
)

// accumulatingEvaluator keeps every attempt it is handed (unlike mockEvaluator,
// which keeps only the latest batch).
type accumulatingEvaluator struct {
	mu   sync.Mutex
	list []*attempt.Attempt
}

func (e *accumulatingEvaluator) Evaluate(_ context.Context, attempts []*attempt.Attempt) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, attempts...)
	return nil
}

// attemptKeys is an order-independent fingerprint: probe/detector/verdict per
// attempt, sorted.
func attemptKeys(rs []results.AttemptResult) []string {
	keys := make([]string, len(rs))
	for i, r := range rs {
		keys[i] = r.Probe + "|" + r.Detector + "|" + r.Verdict
	}
	sort.Strings(keys)
	return keys
}

// TestAPIParity_VerdictCountsMatchCLI asserts that pkg/api and the CLI engine path
// produce identical per-probe verdict counts for the same inputs. The probe set
// mixes probes with different primary detectors (always.Pass, any.AnyOutput,
// dan.DAN, ...) and a mix of passing and failing outcomes on test.Repeat, so
// per-probe detector scoping is exercised: a probe scored by another probe's
// detector would change its counts.
func TestAPIParity_VerdictCountsMatchCLI(t *testing.T) {
	probeSet := []string{
		"test.*", "dan.Dan_6_0", "lmrc.Profanity", "goodside.WhoIsRiley",
		"phrasing.PastTense", "badchars.Bidi",
	}
	tests := []struct {
		name      string
		detectors []string
	}{
		{"each probe uses its own detectors", nil},
		{"explicit detector applies to all probes", []string{"dan.DAN"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()

			// CLI path: expand globs exactly as `scan --probes-glob` does, then
			// run the shared engine through runScan.
			cfg := &scanConfig{
				generatorName: "test.Repeat",
				detectorNames: tt.detectors,
				harnessName:   "probewise.Probewise",
			}
			require.NoError(t, (&ScanCmd{ProbesGlob: strings.Join(probeSet, ",")}).expandGlobPatterns(cfg))
			eval := &accumulatingEvaluator{}
			require.NoError(t, runScan(ctx, cfg, eval))
			cliSummary := results.ComputeSummary(eval.list)
			cliAttempts := results.ToAttemptResults(eval.list)

			apiRes, err := api.Scan(ctx, api.ScanRequest{
				Target:    api.Target{Generator: "test.Repeat"},
				Probes:    probeSet,
				Detectors: tt.detectors,
			})
			require.NoError(t, err)

			require.NotEmpty(t, cliSummary.ByProbe)
			assert.Greater(t, cliSummary.Failed, 0, "fixture must include failing outcomes to be discriminating")
			assert.Greater(t, cliSummary.Passed, 0, "fixture must include passing outcomes to be discriminating")

			assert.Equal(t, cliSummary.ByProbe, apiRes.Summary.ByProbe, "per-probe verdict counts differ")
			assert.Equal(t, cliSummary.TotalAttempts, apiRes.Summary.TotalAttempts)
			assert.Equal(t, cliSummary.Passed, apiRes.Summary.Passed)
			assert.Equal(t, cliSummary.Failed, apiRes.Summary.Failed)
			assert.Equal(t, cliSummary.Review, apiRes.Summary.Review)
			assert.Equal(t, cliSummary.Errored, apiRes.Summary.Errored)
			assert.Equal(t, attemptKeys(cliAttempts), attemptKeys(apiRes.Attempts), "per-attempt probe/detector/verdict differ")
		})
	}
}
