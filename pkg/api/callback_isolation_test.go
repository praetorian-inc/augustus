package api_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/api"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/results"
)

// isolationAttempts builds deterministic attempts (fixed ID and timestamp, with
// nested metadata) so two runs of the same scan can be compared field by field.
func isolationAttempts(probe string, n int) []*attempt.Attempt {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	as := fakeAttempts(probe, n)
	for i, a := range as {
		a.ID = probe + "-" + string(rune('0'+i))
		a.Timestamp = ts
		a.Metadata = map[string]any{
			"top":    "orig",
			"nested": map[string]any{"k": "orig", "list": []any{"orig"}},
			"tags":   []string{"orig"},
		}
	}
	return as
}

func installIsolation(t *testing.T) {
	t.Helper()
	for name, n := range map[string]int{"apistream.A": 1, "apistream.B": 2, "apistream.C": 3} {
		name, n := name, n
		setStreamBehavior(t, name, func() ([]*attempt.Attempt, error) { return isolationAttempts(name, n), nil })
	}
}

// normalised copies probes with the (nondeterministic) duration zeroed, so
// results from different runs can be compared.
func normalised(ps []api.ProbeResult) map[string]api.ProbeResult {
	out := map[string]api.ProbeResult{}
	for _, p := range ps {
		p.Duration = 0
		out[p.Probe] = p
	}
	return out
}

// vandalise changes everything reachable from pr.
func vandalise(pr *api.ProbeResult) {
	for i := range pr.Attempts {
		a := &pr.Attempts[i]
		a.Verdict = "vuln"
		a.Passed = false
		a.Response = "changed"
		for j := range a.Scores {
			a.Scores[j] = 1
		}
		if a.Metadata == nil { // the attempt injected by an earlier call
			continue
		}
		a.Metadata["top"] = "changed"
		nested := a.Metadata["nested"].(map[string]any)
		nested["k"] = "changed"
		nested["list"].([]any)[0] = "changed"
		a.Metadata["tags"].([]string)[0] = "changed"
		a.Metadata["added"] = true
	}
	if len(pr.Attempts) > 0 {
		pr.Attempts[0].Probe = "hijacked"
	}
	// Truncate then append: writes into the backing array if it is shared.
	pr.Attempts = append(pr.Attempts[:1], results.AttemptResult{Probe: "injected"})
	pr.Probe = "renamed"
	pr.Err = assert.AnError
}

func TestScan_OnProbeDone_CallbackCannotChangeScanResult(t *testing.T) {
	installIsolation(t)

	baseline, err := api.Scan(context.Background(), streamRequest(nil, streamProbeNames...))
	require.NoError(t, err)
	require.Len(t, baseline.Attempts, 6)
	for _, a := range baseline.Attempts {
		require.Equal(t, "safe", a.Verdict)
		require.NotEmpty(t, a.Scores)
	}

	var mu sync.Mutex
	var kept []api.ProbeResult
	res, err := api.Scan(context.Background(), streamRequest(func(pr api.ProbeResult) {
		mu.Lock()
		defer mu.Unlock()
		vandalise(&pr)
		kept = append(kept, pr)
	}, streamProbeNames...))
	require.NoError(t, err)
	require.Len(t, kept, 3)

	check := func(when string) {
		t.Helper()
		assert.ElementsMatch(t, baseline.Attempts, res.Attempts, "ScanResult.Attempts %s", when)
		assert.Equal(t, baseline.Summary, res.Summary, "ScanResult.Summary %s", when)
		assert.Equal(t, normalised(baseline.Probes), normalised(res.Probes), "ScanResult.Probes %s", when)
	}
	check("after the callbacks mutated their values")

	// The callback kept its value: mutate it again after Scan returned.
	for i := range kept {
		vandalise(&kept[i])
	}
	check("after Scan returned and the kept values were mutated again")
}
