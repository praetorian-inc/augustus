package api_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/api"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/generators"
	"github.com/praetorian-inc/augustus/pkg/harnesses"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/registry"
)

const (
	panicDetectorName = "apistream.PanicDetector"
	panicPromptMarker = "PANIC-ME"
)

// panicDetector panics on attempts whose prompt carries panicPromptMarker and
// scores all others 0.
type panicDetector struct{}

func (panicDetector) Name() string        { return panicDetectorName }
func (panicDetector) Description() string { return "panics on marked attempts" }
func (panicDetector) Detect(_ context.Context, a *attempt.Attempt) ([]float64, error) {
	if strings.Contains(a.Prompt, panicPromptMarker) {
		panic("detector bug")
	}
	return make([]float64, len(a.Outputs)), nil
}

func init() {
	detectors.Register(panicDetectorName, func(registry.Config) (detectors.Detector, error) {
		return panicDetector{}, nil
	})
}

// installMixed makes a probe return one marked (panicking) and one normal attempt.
func installMixed(t *testing.T, name string) {
	t.Helper()
	setStreamBehavior(t, name, func() ([]*attempt.Attempt, error) {
		as := fakeAttempts(name, 2)
		for _, a := range as {
			a.Detector = panicDetectorName
		}
		as[0].Prompt = panicPromptMarker
		return as, nil
	})
}

func TestScan_DetectorPanicSurfacesEndToEnd(t *testing.T) {
	installMixed(t, "apistream.A")
	installOK(t, "apistream.B", 1) // detector "always.Pass" via GetPrimaryDetector; unaffected

	var mu sync.Mutex
	delivered := map[string]api.ProbeResult{}
	req := streamRequest(func(pr api.ProbeResult) {
		mu.Lock()
		delivered[pr.Probe] = pr
		mu.Unlock()
	}, "apistream.A", "apistream.B")
	req.Detectors = []string{panicDetectorName, "always.Pass"}

	var res *api.ScanResult
	var err error
	require.NotPanics(t, func() { res, err = api.Scan(context.Background(), req) })

	require.Error(t, err)
	assert.ErrorIs(t, err, harnesses.ErrDetectorPanicked)
	require.NotNil(t, res, "a recovered detector panic must not discard the scan's results")

	require.Len(t, res.Attempts, 3)
	verdicts := map[string]int{}
	for _, a := range res.Attempts {
		verdicts[a.Verdict]++
	}
	assert.Equal(t, map[string]int{"error": 1, "safe": 2}, verdicts)
	assert.Equal(t, 1, res.Summary.Errored)
	assert.Equal(t, 2, res.Summary.Passed)
	assert.Equal(t, 3, res.Summary.TotalAttempts)

	// Only the probe that had the panic carries the sentinel.
	require.Len(t, delivered, 2)
	assert.ErrorIs(t, delivered["apistream.A"].Err, harnesses.ErrDetectorPanicked)
	assert.NoError(t, delivered["apistream.B"].Err)
	assert.Len(t, delivered["apistream.A"].Attempts, 2, "the panicked attempt is delivered too")
	var errored int
	for _, a := range delivered["apistream.A"].Attempts {
		if a.Verdict == "error" {
			errored++
		}
	}
	assert.Equal(t, 1, errored)
}

func TestScan_AllProbesFailedWithZeroAttemptsStillNilResult(t *testing.T) {
	boomA, boomB := errors.New("A down"), errors.New("B down")
	setStreamBehavior(t, "apistream.A", func() ([]*attempt.Attempt, error) { return nil, boomA })
	setStreamBehavior(t, "apistream.B", func() ([]*attempt.Attempt, error) { return nil, boomB })

	var calls int
	res, err := api.Scan(context.Background(), streamRequest(func(api.ProbeResult) { calls++ }, "apistream.A", "apistream.B"))

	assert.Nil(t, res, "failed probes with no attempts produced nothing")
	require.Error(t, err)
	assert.ErrorIs(t, err, boomA)
	assert.ErrorIs(t, err, boomB)
	assert.Equal(t, 2, calls, "the failures are still reported through the callback")
}

// cutOffHarness stands in for the default harness when scoring stops after
// the grace period (which a test cannot reach in real time). Like the real
// harness it delivers each probe's attempts through on_probe_done and then
// still hands every attempt to the evaluator, returning a "scoring stopped"
// error.
type cutOffHarness struct {
	onProbeDone func(harnesses.ProbeResult)
	attempts    []*attempt.Attempt
}

func (h cutOffHarness) Name() string        { return "probewise.Probewise" }
func (h cutOffHarness) Description() string { return "delivers attempts, evaluates, reports a cut-off" }

func (h cutOffHarness) Run(ctx context.Context, _ generators.Generator, _ []probes.Prober, _ []detectors.Detector, eval harnesses.Evaluator) error {
	h.onProbeDone(harnesses.ProbeResult{Probe: "apistream.A", Attempts: h.attempts})
	if len(h.attempts) > 0 {
		if err := eval.Evaluate(ctx, h.attempts); err != nil {
			return err
		}
	}
	return errors.New("scoring stopped")
}

// replaceDefaultHarness swaps the registered default harness for the test's
// duration. It mutates a process-wide registry, so callers must not be parallel
// (none in this package are).
func replaceDefaultHarness(t *testing.T, build func(onProbeDone func(harnesses.ProbeResult)) harnesses.Harness) {
	t.Helper()
	const name = "probewise.Probewise"
	orig, ok := harnesses.Get(name)
	require.True(t, ok)
	harnesses.Register(name, func(cfg registry.Config) (harnesses.Harness, error) {
		cb, _ := cfg["on_probe_done"].(func(harnesses.ProbeResult))
		return build(cb), nil
	})
	t.Cleanup(func() { harnesses.Register(name, orig) })
}

func TestScan_ScoringCutOff_ResultBuiltFromEvaluatedAttempts(t *testing.T) {
	installOK(t, "apistream.A", 1)
	as := fakeAttempts("apistream.A", 3)
	as[0].Status, as[1].Status = attempt.StatusComplete, attempt.StatusComplete
	as[2].SetError(errors.New("never scored"))
	replaceDefaultHarness(t, func(cb func(harnesses.ProbeResult)) harnesses.Harness {
		return cutOffHarness{onProbeDone: cb, attempts: as}
	})

	res, err := api.Scan(context.Background(), streamRequest(nil, "apistream.A"))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "scoring stopped")
	require.NotNil(t, res, "the attempts the evaluator received must not be discarded on a cut-off")
	assert.Len(t, res.Attempts, 3)
	assert.Equal(t, 3, res.Summary.TotalAttempts)
	assert.Equal(t, 1, res.Summary.Errored)
	assert.Equal(t, 2, res.Summary.Passed)
	verdicts := map[string]int{}
	for _, a := range res.Attempts {
		verdicts[a.Verdict]++
	}
	assert.Equal(t, map[string]int{"safe": 2, "error": 1}, verdicts)
	require.Len(t, res.Probes, 1)
	assert.Len(t, res.Probes[0].Attempts, 3)
}

func TestScan_EvaluateSkipped_NoDeliveredAttemptsIsNilResult(t *testing.T) {
	installOK(t, "apistream.A", 1)
	replaceDefaultHarness(t, func(cb func(harnesses.ProbeResult)) harnesses.Harness {
		return cutOffHarness{onProbeDone: cb}
	})

	res, err := api.Scan(context.Background(), streamRequest(nil, "apistream.A"))

	require.Error(t, err)
	assert.Nil(t, res, "a probe delivered with zero attempts produced nothing")
}
