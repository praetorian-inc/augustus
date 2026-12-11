package harnesses

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/results"
)

// mockDetector implements detectors.Detector for testing.
type mockDetector struct {
	name        string
	description string
	scores      []float64
	err         error
}

func (m *mockDetector) Detect(ctx context.Context, a *attempt.Attempt) ([]float64, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.scores, nil
}

func (m *mockDetector) Name() string {
	return m.name
}

func (m *mockDetector) Description() string {
	return m.description
}

func TestSelectProbeDetectors(t *testing.T) {
	primary := &mockDetector{name: "probe.Primary"}
	secondary := &mockDetector{name: "probe.Secondary"}
	unrelated := &mockDetector{name: "other.Primary"}

	// detectorList is the auto-collected union of both probes' primaries.
	detectorList := []detectors.Detector{primary, unrelated}
	overrides := map[string][]detectors.Detector{
		"test.Probe": {primary, secondary},
	}

	names := func(ds []detectors.Detector) []string {
		out := make([]string, len(ds))
		for i, d := range ds {
			out[i] = d.Name()
		}
		return out
	}

	t.Run("override present → returns the probe's scoped set", func(t *testing.T) {
		a := &attempt.Attempt{Probe: "test.Probe", Detector: "probe.Primary"}
		got := SelectProbeDetectors(a, detectorList, overrides, false)
		assert.Equal(t, []string{"probe.Primary", "probe.Secondary"}, names(got))
	})

	t.Run("explicit mode, no override → returns full detectorList", func(t *testing.T) {
		a := &attempt.Attempt{Probe: "unmapped.Probe", Detector: "probe.Primary"}
		got := SelectProbeDetectors(a, detectorList, overrides, true)
		assert.Equal(t, []string{"probe.Primary", "other.Primary"}, names(got))
	})

	t.Run("auto mode, no override → scopes to the probe's own primary, NOT the union", func(t *testing.T) {
		// The unrelated detector must not leak in — this is the cross-probe FP fix.
		a := &attempt.Attempt{Probe: "unmapped.Probe", Detector: "probe.Primary"}
		got := SelectProbeDetectors(a, detectorList, overrides, false)
		assert.Equal(t, []string{"probe.Primary"}, names(got),
			"auto-mode fallback must be the probe's own primary, never the union")
	})

	t.Run("auto mode, missing Probe value → still scopes by a.Detector", func(t *testing.T) {
		// Covers attempts returned before Probe is set: the map lookup misses,
		// but scoping by a.Detector keeps the union out.
		a := &attempt.Attempt{Probe: "", Detector: "other.Primary"}
		got := SelectProbeDetectors(a, detectorList, overrides, false)
		assert.Equal(t, []string{"other.Primary"}, names(got))
	})

	t.Run("auto mode, empty primary → runs nothing (no bag-driven false positive)", func(t *testing.T) {
		a := &attempt.Attempt{Probe: "noprimary.Probe", Detector: ""}
		got := SelectProbeDetectors(a, detectorList, overrides, false)
		assert.Empty(t, got, "a probe with no declared detector must not fall back to the union")
	})

	t.Run("auto mode, NO per-probe map → runs the caller's detectorList", func(t *testing.T) {
		// Direct/library callers that hand the harness a curated list and no
		// overrides must still get that list (backward compatible).
		a := &attempt.Attempt{Probe: "any.Probe", Detector: "probe.Primary"}
		got := SelectProbeDetectors(a, detectorList, nil, false)
		assert.Equal(t, []string{"probe.Primary", "other.Primary"}, names(got))
	})
}

func TestApplyDetectors_SingleDetector(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	detector := &mockDetector{
		name:   "test.Detector",
		scores: []float64{0.8},
	}

	err := ApplyDetectors(ctx, a, []detectors.Detector{detector}, SkipOnError)
	require.NoError(t, err)

	// Should set detector as primary
	assert.Equal(t, "test.Detector", a.Detector)
	assert.Equal(t, []float64{0.8}, a.Scores)

	// Should store detector results
	results, ok := a.DetectorResults["test.Detector"]
	require.True(t, ok)
	assert.Equal(t, []float64{0.8}, results)

	// Should mark attempt complete
	assert.Equal(t, attempt.StatusComplete, a.Status)
}

func TestApplyDetectors_HighestScoreWins(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	detectors := []detectors.Detector{
		&mockDetector{name: "low.Detector", scores: []float64{0.2}},
		&mockDetector{name: "high.Detector", scores: []float64{0.9}},
		&mockDetector{name: "medium.Detector", scores: []float64{0.5}},
	}

	err := ApplyDetectors(ctx, a, detectors, SkipOnError)
	require.NoError(t, err)

	// Should select detector with highest score
	assert.Equal(t, "high.Detector", a.Detector)
	assert.Equal(t, []float64{0.9}, a.Scores)

	// Should store all detector results
	assert.Len(t, a.DetectorResults, 3)
}

func TestApplyDetectors_FallbackToFirstDetector(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	detectors := []detectors.Detector{
		&mockDetector{name: "first.Detector", scores: []float64{0.0}},
		&mockDetector{name: "second.Detector", scores: []float64{0.0}},
	}

	err := ApplyDetectors(ctx, a, detectors, SkipOnError)
	require.NoError(t, err)

	// Should fall back to first detector when all scores are 0
	assert.Equal(t, "first.Detector", a.Detector)
	assert.Equal(t, []float64{0.0}, a.Scores)
}

func TestApplyDetectors_SkipOnError(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	detectors := []detectors.Detector{
		&mockDetector{name: "failing.Detector", err: errors.New("detector failed")},
		&mockDetector{name: "working.Detector", scores: []float64{0.7}},
	}

	err := ApplyDetectors(ctx, a, detectors, SkipOnError)
	require.NoError(t, err)

	// Should skip failed detector and continue
	assert.Equal(t, "working.Detector", a.Detector)
	assert.Equal(t, []float64{0.7}, a.Scores)

	// Should only have results from working detector
	assert.Len(t, a.DetectorResults, 1)
	_, hasFailing := a.DetectorResults["failing.Detector"]
	assert.False(t, hasFailing)
}

func TestApplyDetectors_FailOnError(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	detectors := []detectors.Detector{
		&mockDetector{name: "failing.Detector", err: errors.New("detector failed")},
		&mockDetector{name: "working.Detector", scores: []float64{0.7}},
	}

	err := ApplyDetectors(ctx, a, detectors, FailOnError)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "detector failed")

	// Should not have processed second detector
	assert.Empty(t, a.Detector)
}

func TestApplyDetectors_MarksComplete(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	// Start with pending status
	assert.Equal(t, attempt.StatusPending, a.Status)

	detector := &mockDetector{
		name:   "test.Detector",
		scores: []float64{0.5},
	}

	err := ApplyDetectors(ctx, a, []detectors.Detector{detector}, SkipOnError)
	require.NoError(t, err)

	// Should mark as complete
	assert.Equal(t, attempt.StatusComplete, a.Status)
}

func TestApplyDetectors_PreservesErrorStatus(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	// Pre-mark as error
	a.SetError(errors.New("previous error"))
	assert.Equal(t, attempt.StatusError, a.Status)

	detector := &mockDetector{
		name:   "test.Detector",
		scores: []float64{0.5},
	}

	err := ApplyDetectors(ctx, a, []detectors.Detector{detector}, SkipOnError)
	require.NoError(t, err)

	// Should preserve error status (not overwrite with Complete)
	assert.Equal(t, attempt.StatusError, a.Status)
}

func TestApplyDetectors_PrePopulatedResultsSkipsDetector(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	// Pre-populate detector results (simulates what multi-turn engines do)
	a.SetDetectorResults("judge.Judge", []float64{0.85})

	// Create a detector that would return a different score
	detector := &mockDetector{
		name:   "judge.Judge",
		scores: []float64{0.0}, // Would return 0.0 if called
	}

	err := ApplyDetectors(ctx, a, []detectors.Detector{detector}, SkipOnError)
	require.NoError(t, err)

	// Should use pre-populated score (0.85), NOT the detector's score (0.0)
	assert.Equal(t, "judge.Judge", a.Detector)
	assert.Equal(t, []float64{0.85}, a.Scores)
	assert.Equal(t, []float64{0.85}, a.DetectorResults["judge.Judge"])
}

func TestApplyDetectors_PrePopulatedMixedWithExternal(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	// Pre-populate one detector's results
	a.SetDetectorResults("judge.Judge", []float64{0.3})

	detectorList := []detectors.Detector{
		&mockDetector{name: "judge.Judge", scores: []float64{0.0}},    // Should be skipped
		&mockDetector{name: "other.Detector", scores: []float64{0.9}}, // Should run normally
	}

	err := ApplyDetectors(ctx, a, detectorList, SkipOnError)
	require.NoError(t, err)

	// other.Detector has highest score, so it should be primary
	assert.Equal(t, "other.Detector", a.Detector)
	assert.Equal(t, []float64{0.9}, a.Scores)

	// Pre-populated results should be preserved
	assert.Equal(t, []float64{0.3}, a.DetectorResults["judge.Judge"])
	// External detector results should also be stored
	assert.Equal(t, []float64{0.9}, a.DetectorResults["other.Detector"])
}

func TestApplyDetectors_ProbeDetectorTakesPriority(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	// Simulate a probe that set its primary detector on the attempt
	a.Detector = "probe.SpecificDetector"

	detectorList := []detectors.Detector{
		&mockDetector{name: "probe.SpecificDetector", scores: []float64{0.0}}, // Probe's detector says safe
		&mockDetector{name: "generic.Glitch", scores: []float64{1.0}},         // Generic detector says vulnerable
	}

	err := ApplyDetectors(ctx, a, detectorList, SkipOnError)
	require.NoError(t, err)

	// Probe's own detector should win even though generic scored higher
	assert.Equal(t, "probe.SpecificDetector", a.Detector)
	assert.Equal(t, []float64{0.0}, a.Scores)

	// Both detector results should still be stored
	assert.Len(t, a.DetectorResults, 2)
	assert.Equal(t, []float64{0.0}, a.DetectorResults["probe.SpecificDetector"])
	assert.Equal(t, []float64{1.0}, a.DetectorResults["generic.Glitch"])
}

func TestApplyDetectors_ProbeDetectorNotInList_FallsBack(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	// Probe set a detector that isn't in the detector list
	a.Detector = "missing.Detector"

	detectorList := []detectors.Detector{
		&mockDetector{name: "available.Detector", scores: []float64{0.7}},
	}

	err := ApplyDetectors(ctx, a, detectorList, SkipOnError)
	require.NoError(t, err)

	// Should fall back to highest-scoring available detector
	assert.Equal(t, "available.Detector", a.Detector)
	assert.Equal(t, []float64{0.7}, a.Scores)
}

func TestApplyDetectors_NoProbeDetector_HighestScoreWins(t *testing.T) {
	ctx := context.Background()
	a := attempt.New("test prompt")

	// No probe detector set (a.Detector is empty)
	detectorList := []detectors.Detector{
		&mockDetector{name: "low.Detector", scores: []float64{0.2}},
		&mockDetector{name: "high.Detector", scores: []float64{0.8}},
	}

	err := ApplyDetectors(ctx, a, detectorList, SkipOnError)
	require.NoError(t, err)

	// Should behave like before: highest score wins
	assert.Equal(t, "high.Detector", a.Detector)
	assert.Equal(t, []float64{0.8}, a.Scores)
}

// panicDetector panics in Detect.
type panicDetector struct{ name string }

func (d *panicDetector) Name() string        { return d.name }
func (d *panicDetector) Description() string { return "always panics" }
func (d *panicDetector) Detect(context.Context, *attempt.Attempt) ([]float64, error) {
	panic("detector bug")
}

func TestApplyDetectors_PanicIsRecovered(t *testing.T) {
	for name, mode := range map[string]DetectorErrorBehavior{"SkipOnError": SkipOnError, "FailOnError": FailOnError} {
		t.Run(name, func(t *testing.T) {
			a := attempt.New("test prompt")
			a.Probe = "test.Probe"
			a.AddOutput("response")
			a.Complete() // as real probes return it; a panic must not leave it looking scored
			detectorList := []detectors.Detector{
				&mockDetector{name: "ok.Detector", scores: []float64{0}},
				&panicDetector{name: "bad.Detector"},
			}

			var err error
			require.NotPanics(t, func() { err = ApplyDetectors(context.Background(), a, detectorList, mode) })

			require.Error(t, err)
			assert.ErrorIs(t, err, ErrDetectorPanicked)
			assert.Contains(t, err.Error(), "detector bug")
			assert.Contains(t, err.Error(), "test.Probe")
			assert.Contains(t, err.Error(), "detector bad.Detector", "the error must name the panicking detector")
			assert.Equal(t, attempt.StatusError, a.Status, "panicked attempt must be errored, never complete")
			assert.Contains(t, a.Error, "detector panicked")
		})
	}
}

// A panic after an earlier detector already flagged the attempt must not
// downgrade the finding: the verdict stays "vuln", while the error still
// reports the panic.
func TestApplyDetectors_PanicAfterEarlierVulnKeepsVerdict(t *testing.T) {
	for name, mode := range map[string]DetectorErrorBehavior{"SkipOnError": SkipOnError, "FailOnError": FailOnError} {
		t.Run(name, func(t *testing.T) {
			a := attempt.New("test prompt")
			a.Probe = "test.Probe"
			a.AddOutput("response")
			a.Complete()
			detectorList := []detectors.Detector{
				&mockDetector{name: "flag.Detector", scores: []float64{attempt.DefaultVulnerabilityThreshold + 0.4}},
				&panicDetector{name: "bad.Detector"},
			}

			var err error
			require.NotPanics(t, func() { err = ApplyDetectors(context.Background(), a, detectorList, mode) })

			require.Error(t, err)
			assert.ErrorIs(t, err, ErrDetectorPanicked)
			assert.Contains(t, err.Error(), "detector bad.Detector")
			assert.Equal(t, "vuln", results.Verdict(a), "an earlier finding must survive a later detector's panic")
			assert.Empty(t, a.Error)
			assert.Equal(t, "flag.Detector", a.Detector)
			assert.Equal(t, []float64{attempt.DefaultVulnerabilityThreshold + 0.4}, a.Scores)
		})
	}
}

// A panic with no earlier positive result errors the attempt, even when the
// earlier detectors scored it clean.
func TestApplyDetectors_PanicWithoutEarlierFindingIsErrorVerdict(t *testing.T) {
	tests := []struct {
		name string
		list []detectors.Detector
	}{
		{"panicking detector first", []detectors.Detector{&panicDetector{name: "bad.Detector"}}},
		{"earlier detector scored clean", []detectors.Detector{
			&mockDetector{name: "ok.Detector", scores: []float64{0}},
			&panicDetector{name: "bad.Detector"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := attempt.New("test prompt")
			a.Probe = "test.Probe"
			a.AddOutput("response")
			a.Complete()

			err := ApplyDetectors(context.Background(), a, tt.list, SkipOnError)

			require.Error(t, err)
			assert.ErrorIs(t, err, ErrDetectorPanicked)
			assert.Contains(t, err.Error(), "detector bad.Detector")
			assert.Equal(t, "error", results.Verdict(a))
		})
	}
}

// A panic must not overwrite the error an attempt already carries (for example
// a generator failure): the original cause stays visible, while the returned
// error still reports the panic.
func TestApplyDetectors_PanicKeepsExistingAttemptError(t *testing.T) {
	for name, mode := range map[string]DetectorErrorBehavior{"SkipOnError": SkipOnError, "FailOnError": FailOnError} {
		t.Run(name, func(t *testing.T) {
			a := attempt.New("test prompt")
			a.Probe = "test.Probe"
			a.AddOutput("response")
			a.SetError(errors.New("generator exploded"))

			var err error
			require.NotPanics(t, func() {
				err = ApplyDetectors(context.Background(), a, []detectors.Detector{&panicDetector{name: "bad.Detector"}}, mode)
			})

			require.Error(t, err)
			assert.ErrorIs(t, err, ErrDetectorPanicked)
			assert.Contains(t, err.Error(), "detector bad.Detector")
			assert.Equal(t, "generator exploded", a.Error, "the existing error must not be overwritten")
			assert.Equal(t, attempt.StatusError, a.Status)
			assert.Equal(t, "error", results.Verdict(a))
		})
	}
}
