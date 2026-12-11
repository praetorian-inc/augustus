package probewise

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/harnesses"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/results"
)

const panicMarker = "PANIC-ME"

// panicDetector panics on attempts whose prompt contains panicMarker and
// scores every other attempt 0.
type panicDetector struct{ streamDetector }

func (d *panicDetector) Detect(ctx context.Context, a *attempt.Attempt) ([]float64, error) {
	if strings.Contains(a.Prompt, panicMarker) {
		panic("detector bug on " + a.ID)
	}
	return d.streamDetector.Detect(ctx, a)
}

// mixedProbe returns two attempts: "<name>-panic" (marked) and "<name>-ok".
func mixedProbe(name string) *streamProbe {
	return &streamProbe{name: name, fn: func(context.Context) ([]*attempt.Attempt, error) {
		as := streamAttempts(name, 2)
		as[0].ID, as[0].Prompt = name+"-panic", panicMarker
		as[1].ID = name + "-ok"
		return as, nil
	}}
}

func TestProbewise_DetectorPanic_RecoveredPerAttemptAndScanContinues(t *testing.T) {
	var mu sync.Mutex
	var processed []string
	probeErrs := map[string]error{}
	eval := &streamEvaluator{}
	h := newStreamHarness(t, nil,
		func(a *attempt.Attempt) {
			mu.Lock()
			processed = append(processed, a.ID)
			mu.Unlock()
		},
		func(r harnesses.ProbeResult) {
			mu.Lock()
			probeErrs[r.Probe] = r.Err
			mu.Unlock()
		})

	var err error
	require.NotPanics(t, func() {
		err = h.Run(context.Background(), streamGen(),
			[]probes.Prober{mixedProbe("m1"), mixedProbe("m2"), okProbe("clean", 2)},
			[]detectors.Detector{&panicDetector{}}, eval)
	})

	// The harness error and the panicking probes' errors wrap the sentinel;
	// the clean probe's does not.
	require.Error(t, err)
	assert.ErrorIs(t, err, harnesses.ErrDetectorPanicked)
	assert.Contains(t, err.Error(), "detector bug on m1-panic")
	assert.Contains(t, err.Error(), "detector bug on m2-panic")
	assert.NotContains(t, err.Error(), "probes failed", "a detector panic is not a probe failure")
	assert.ErrorIs(t, probeErrs["m1"], harnesses.ErrDetectorPanicked)
	assert.ErrorIs(t, probeErrs["m2"], harnesses.ErrDetectorPanicked)
	assert.NoError(t, probeErrs["clean"])
	require.Len(t, probeErrs, 3)

	// Every attempt, panicked or not, is streamed and reaches the evaluator.
	want := []string{"m1-panic", "m1-ok", "m2-panic", "m2-ok", "clean-0", "clean-1"}
	assert.ElementsMatch(t, want, processed)
	assert.ElementsMatch(t, want, streamIDs(eval.attempts))

	for _, a := range eval.attempts {
		if strings.HasSuffix(a.ID, "-panic") {
			assert.Equal(t, attempt.StatusError, a.Status, a.ID)
			assert.Equal(t, "error", results.Verdict(a), "%s must never read as safe", a.ID)
			assert.NotContains(t, a.DetectorResults, streamDetectorName, a.ID)
			continue
		}
		assert.Equal(t, attempt.StatusComplete, a.Status, a.ID)
		assert.Equal(t, "safe", results.Verdict(a), a.ID)
		assert.Contains(t, a.DetectorResults, streamDetectorName, "%s must be scored normally", a.ID)
	}
}
