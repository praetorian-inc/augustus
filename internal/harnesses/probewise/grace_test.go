package probewise

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/harnesses"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/results"
	"github.com/praetorian-inc/augustus/pkg/scanner"
)

// slowCtxDetector sleeps per attempt but returns as soon as its ctx is done.
// It cancels the scan context on its first call, so the scoring grace period
// starts while detection is still in progress.
type slowCtxDetector struct {
	cancelScan context.CancelFunc
	delay      time.Duration // zero means 200ms
	once       sync.Once
	calls      atomic.Int32
}

func (d *slowCtxDetector) Name() string        { return streamDetectorName }
func (d *slowCtxDetector) Description() string { return "slow, ctx-aware" }
func (d *slowCtxDetector) Detect(ctx context.Context, a *attempt.Attempt) ([]float64, error) {
	d.calls.Add(1)
	if d.cancelScan != nil {
		d.once.Do(d.cancelScan)
	}
	delay := d.delay
	if delay == 0 {
		delay = 200 * time.Millisecond
	}
	select {
	case <-time.After(delay):
		return make([]float64, len(a.Outputs)), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// cutoffDetector returns a vuln score (1.0) for attempts matching vulnFor and
// otherwise cancels the scan (once) and blocks until its ctx is done.
type cutoffDetector struct {
	name       string
	cancelScan context.CancelFunc
	vulnFor    func(*attempt.Attempt) bool
	once       sync.Once
}

func (d *cutoffDetector) Name() string        { return d.name }
func (d *cutoffDetector) Description() string { return "vuln, or block until cut off" }
func (d *cutoffDetector) Detect(ctx context.Context, a *attempt.Attempt) ([]float64, error) {
	if d.vulnFor != nil && d.vulnFor(a) {
		scores := make([]float64, len(a.Outputs))
		for i := range scores {
			scores[i] = 1.0
		}
		return scores, nil
	}
	if d.cancelScan != nil {
		d.once.Do(d.cancelScan)
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// completedProbe returns n attempts already Complete(), as real probes do
// (pkg/probes/run.go): an unscored attempt looks "safe" to results.Verdict.
func completedProbe(name string, n int) *streamProbe {
	return &streamProbe{name: name, fn: func(context.Context) ([]*attempt.Attempt, error) {
		as := streamAttempts(name, n)
		for _, a := range as {
			a.Complete()
		}
		return as, nil
	}}
}

// graceRecorder captures everything the harness delivers.
type graceRecorder struct {
	mu       sync.Mutex
	streamed []*attempt.Attempt
	probes   map[string][]harnesses.ProbeResult
}

func (r *graceRecorder) onAttempt(a *attempt.Attempt) {
	r.mu.Lock()
	r.streamed = append(r.streamed, a)
	r.mu.Unlock()
}

func (r *graceRecorder) onProbe(p harnesses.ProbeResult) {
	r.mu.Lock()
	if r.probes == nil {
		r.probes = map[string][]harnesses.ProbeResult{}
	}
	r.probes[p.Probe] = append(r.probes[p.Probe], p)
	r.mu.Unlock()
}

func (r *graceRecorder) streamedByID() map[string]*attempt.Attempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]*attempt.Attempt{}
	for _, a := range r.streamed {
		out[a.ID] = a
	}
	return out
}

// assertDeliveredOnceAndNeverFalselySafe checks the cut-off invariants over
// every attempt: streamed exactly once, delivered via its probe, and "safe"
// only if a detector actually scored it.
func (r *graceRecorder) assertDeliveredOnceAndNeverFalselySafe(t *testing.T, wantIDs []string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()

	counts := map[string]int{}
	for _, a := range r.streamed {
		counts[a.ID]++
	}
	for _, id := range wantIDs {
		assert.Equal(t, 1, counts[id], "attempt %s must be streamed exactly once", id)
	}
	assert.Len(t, counts, len(wantIDs), "no unexpected attempts streamed")

	for _, ps := range r.probes {
		for _, p := range ps {
			for _, a := range p.Attempts {
				if results.Verdict(a) == "safe" {
					assert.NotEmpty(t, a.DetectorResults, "attempt %s is 'safe' but was never scored", a.ID)
				}
			}
		}
	}
	for _, a := range r.streamed {
		if results.Verdict(a) == "safe" {
			assert.NotEmpty(t, a.DetectorResults, "streamed attempt %s is 'safe' but was never scored", a.ID)
		}
	}
}

// assertEvaluatedAll checks that the evaluator ran after the cut-off with
// exactly wantIDs, and that none of the attempts it received reads "safe"
// unless a detector actually scored it.
func assertEvaluatedAll(t *testing.T, eval *streamEvaluator, wantIDs []string) {
	t.Helper()
	require.NotNil(t, eval.attempts, "the evaluator must run even when scoring was cut off")
	assert.ElementsMatch(t, wantIDs, streamIDs(eval.attempts))
	for _, a := range eval.attempts {
		if results.Verdict(a) == "safe" {
			assert.NotEmpty(t, a.DetectorResults, "evaluated attempt %s is 'safe' but was never scored", a.ID)
		}
	}
}

func shortGrace(t *testing.T, d time.Duration) {
	t.Helper()
	old := scoringGrace
	scoringGrace = d
	t.Cleanup(func() { scoringGrace = old })
}

func runInBackground(h harnesses.Harness, ctx context.Context, probeList []probes.Prober, dets []detectors.Detector, eval harnesses.Evaluator) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- h.Run(ctx, streamGen(), probeList, dets, eval) }()
	return ch
}

// Real path (no harness swapping): when the scan context ends while detection
// is slow, scoring is bounded by scoringGrace, every probe is still reported
// exactly once, cut-off probes say so, and the evaluator still receives every
// attempt. No attempt that was never scored may read as "safe".
func TestProbewise_ScoringGrace_StopsScoringReportsEveryProbe(t *testing.T) {
	shortGrace(t, 50*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	det := &slowCtxDetector{cancelScan: cancel}
	eval := &streamEvaluator{}
	rec := &graceRecorder{}
	h := newStreamHarness(t, nil, rec.onAttempt, rec.onProbe)

	probeList := []probes.Prober{completedProbe("p1", 3), completedProbe("p2", 3), completedProbe("p3", 3)}

	start := time.Now()
	err := recv(t, runInBackground(h, ctx, probeList, []detectors.Detector{det}, eval), "Run to return")
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded, "grace expiry wraps DeadlineExceeded")
	assert.Contains(t, err.Error(), "scoring grace")
	assert.Less(t, elapsed, 3*time.Second, "scoring must be bounded by the grace period, not the detector's 9 x 200ms")
	assert.Less(t, int(det.calls.Load()), 9, "detection must stop before scoring every attempt")

	var wantIDs []string
	for _, name := range []string{"p1", "p2", "p3"} {
		got := rec.probes[name]
		require.Len(t, got, 1, "probe %s must be delivered exactly once", name)
		require.Error(t, got[0].Err, "probe %s was cut off", name)
		assert.Contains(t, got[0].Err.Error(), "scoring stopped")
		require.Len(t, got[0].Attempts, 3, "probe %s keeps its attempts", name)
		for _, a := range got[0].Attempts {
			wantIDs = append(wantIDs, a.ID)
			assert.Equal(t, "error", results.Verdict(a), "attempt %s was never scored", a.ID)
			assert.Contains(t, a.Error, "not scored", "attempt %s", a.ID)
			assert.Empty(t, a.DetectorResults, "attempt %s was never scored", a.ID)
		}
	}
	rec.assertDeliveredOnceAndNeverFalselySafe(t, wantIDs)
	assertEvaluatedAll(t, eval, wantIDs)
	for _, a := range eval.attempts {
		assert.Equal(t, "error", results.Verdict(a), "evaluator must see unscored attempt %s as errored", a.ID)
	}
}

// A single-attempt probe cut off mid-detection is reported as cut off, its
// attempt is errored (not "safe"), and the evaluator still receives it.
func TestProbewise_ScoringGrace_SingleAttemptCutOffMidDetection(t *testing.T) {
	shortGrace(t, 50*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	det := &slowCtxDetector{cancelScan: cancel, delay: 5 * time.Second}
	eval := &streamEvaluator{}
	rec := &graceRecorder{}
	h := newStreamHarness(t, nil, rec.onAttempt, rec.onProbe)

	err := recv(t, runInBackground(h, ctx, []probes.Prober{completedProbe("solo", 1)}, []detectors.Detector{det}, eval), "Run to return")

	require.Error(t, err)
	assertEvaluatedAll(t, eval, []string{"solo-0"})
	assert.Equal(t, "error", results.Verdict(eval.attempts[0]))
	require.Len(t, rec.probes["solo"], 1)
	pr := rec.probes["solo"][0]
	require.Error(t, pr.Err)
	assert.Contains(t, pr.Err.Error(), "scoring stopped")
	require.Len(t, pr.Attempts, 1)
	assert.Equal(t, "error", results.Verdict(pr.Attempts[0]))
	assert.Contains(t, pr.Attempts[0].Error, "not scored")
	rec.assertDeliveredOnceAndNeverFalselySafe(t, []string{"solo-0"})
}

// A positive detection made before the cut-off is never downgraded to error.
func TestProbewise_ScoringGrace_KeepsPositiveDetection(t *testing.T) {
	tests := []struct {
		name string
		// build returns the detectors for a given scan-cancel func.
		build func(cancel context.CancelFunc) []detectors.Detector
	}{
		{
			name: "attempt fully scored vuln before the cut-off",
			build: func(cancel context.CancelFunc) []detectors.Detector {
				return []detectors.Detector{&cutoffDetector{
					name:       streamDetectorName,
					cancelScan: cancel,
					vulnFor:    func(a *attempt.Attempt) bool { return strings.HasSuffix(a.ID, "-0") },
				}}
			},
		},
		{
			name: "attempt flagged by one detector while a second is cut off",
			build: func(cancel context.CancelFunc) []detectors.Detector {
				return []detectors.Detector{
					&cutoffDetector{name: "quick.Vuln", vulnFor: func(*attempt.Attempt) bool { return true }},
					&cutoffDetector{name: streamDetectorName, cancelScan: cancel},
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shortGrace(t, 50*time.Millisecond)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			eval := &streamEvaluator{}
			rec := &graceRecorder{}
			h := newStreamHarness(t, nil, rec.onAttempt, rec.onProbe)

			err := recv(t, runInBackground(h, ctx, []probes.Prober{completedProbe("p1", 2)}, tt.build(cancel), eval), "Run to return")

			require.Error(t, err)
			assertEvaluatedAll(t, eval, []string{"p1-0", "p1-1"})
			byID := rec.streamedByID()
			require.Contains(t, byID, "p1-0")
			require.Contains(t, byID, "p1-1")
			assert.Equal(t, "vuln", results.Verdict(byID["p1-0"]), "positive detection must survive the cut-off")
			assert.Empty(t, byID["p1-0"].Error)
			assert.Equal(t, "error", results.Verdict(byID["p1-1"]), "unreached attempt is errored")
			assert.Contains(t, byID["p1-1"].Error, "not scored")
			rec.assertDeliveredOnceAndNeverFalselySafe(t, []string{"p1-0", "p1-1"})

			evalByID := map[string]*attempt.Attempt{}
			for _, a := range eval.attempts {
				evalByID[a.ID] = a
			}
			assert.Equal(t, "vuln", results.Verdict(evalByID["p1-0"]), "the evaluator must see the vuln verdict")
			assert.Equal(t, "error", results.Verdict(evalByID["p1-1"]), "the evaluator must see the unreached attempt as errored")
		})
	}
}

// run.timeout path: the scanner's own Timeout fires, the caller's ctx stays
// live, yet scoring must still be bounded by the grace period.
func TestProbewise_ScoringGrace_RunTimeoutWithLiveCallerContext(t *testing.T) {
	shortGrace(t, 50*time.Millisecond)

	ctx := context.Background()
	opts := scanner.DefaultOptions()
	opts.Timeout = 100 * time.Millisecond

	// "fast" finishes immediately and enters slow scoring; "stuck" runs until
	// the scan timeout and returns partial attempts.
	stuck := &streamProbe{name: "stuck", fn: func(ctx context.Context) ([]*attempt.Attempt, error) {
		<-ctx.Done()
		as := streamAttempts("stuck", 2)
		for _, a := range as {
			a.Complete()
		}
		return as, ctx.Err()
	}}
	det := &slowCtxDetector{delay: 5 * time.Second}
	eval := &streamEvaluator{}
	rec := &graceRecorder{}
	h := newStreamHarness(t, &opts, rec.onAttempt, rec.onProbe)

	start := time.Now()
	err := recv(t, runInBackground(h, ctx, []probes.Prober{completedProbe("fast", 2), stuck}, []detectors.Detector{det}, eval), "Run to return")
	elapsed := time.Since(start)

	require.NoError(t, ctx.Err(), "the caller's context must not have been cancelled")
	require.Error(t, err)
	assert.Less(t, elapsed, 3*time.Second, "scoring must not run for the detector's 5s per attempt")
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, err.Error(), "scoring grace")
	assert.Contains(t, err.Error(), "scan interrupted", "the scan-interrupted error must survive")

	wantIDs := []string{"fast-0", "fast-1", "stuck-0", "stuck-1"}
	assertEvaluatedAll(t, eval, wantIDs)
	rec.assertDeliveredOnceAndNeverFalselySafe(t, wantIDs)
	for id, a := range rec.streamedByID() {
		assert.Equal(t, "error", results.Verdict(a), "attempt %s was never scored", id)
	}
}

var errProbeSentinel = errors.New("probe sentinel")

// On a cut-off, probe errors are still reachable with errors.Is from Run's
// error, alongside the grace-expiry cause.
func TestProbewise_ScoringGrace_ProbeErrorSentinelSurvivesCutOff(t *testing.T) {
	shortGrace(t, 50*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := scanner.DefaultOptions()
	opts.Concurrency = 1 // "bad" is fully counted before "good" starts

	bad := &streamProbe{name: "bad", fn: func(context.Context) ([]*attempt.Attempt, error) {
		return nil, errors.Join(errors.New("upstream refused"), errProbeSentinel)
	}}
	det := &slowCtxDetector{cancelScan: cancel}
	rec := &graceRecorder{}
	h := newStreamHarness(t, &opts, rec.onAttempt, rec.onProbe)

	err := recv(t, runInBackground(h, ctx, []probes.Prober{bad, completedProbe("good", 2)}, []detectors.Detector{det}, &streamEvaluator{}), "Run to return")

	require.Error(t, err)
	assert.ErrorIs(t, err, errProbeSentinel, "probe sentinel must survive the cut-off")
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, err.Error(), "scoring grace")
	rec.assertDeliveredOnceAndNeverFalselySafe(t, []string{"good-0", "good-1"})
}
