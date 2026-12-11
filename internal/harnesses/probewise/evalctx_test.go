package probewise

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/scanner"
)

// ctxEvaluator records what context evaluation ran on. With block set it waits
// for that context to end, as a ctx-aware evaluator (e.g. an LLM judge) would.
type ctxEvaluator struct {
	block bool
	// scoreCtx, if set, is waited on before returning. Run ends the scoring
	// context once scoring is over, before evaluation starts, so this wait
	// returns at once; it confirms scoring is finished when evaluation runs.
	scoreCtx    *atomic.Pointer[context.Context]
	called      atomic.Bool
	hadDeadline atomic.Bool
}

func (e *ctxEvaluator) Evaluate(ctx context.Context, _ []*attempt.Attempt) error {
	e.called.Store(true)
	_, ok := ctx.Deadline()
	e.hadDeadline.Store(ok)
	if e.block {
		<-ctx.Done()
		if e.scoreCtx != nil {
			<-(*e.scoreCtx.Load()).Done()
		}
		return ctx.Err()
	}
	return nil
}

// quickDetector scores every output safe immediately and remembers the
// scoring context it was given.
type quickDetector struct {
	scoreCtx atomic.Pointer[context.Context]
}

func (d *quickDetector) Name() string        { return streamDetectorName }
func (d *quickDetector) Description() string { return "quick" }
func (d *quickDetector) Detect(ctx context.Context, a *attempt.Attempt) ([]float64, error) {
	d.scoreCtx.Store(&ctx)
	return make([]float64, len(a.Outputs)), nil
}

// After run.timeout interrupts the scan (the caller's ctx stays live), a
// ctx-aware evaluator must be bounded by a fresh scoringGrace, not hang.
func TestProbewise_EvalGrace_RunTimeoutWithLiveCallerContext(t *testing.T) {
	shortGrace(t, 50*time.Millisecond)

	ctx := context.Background()
	opts := scanner.DefaultOptions()
	opts.Timeout = 100 * time.Millisecond
	stuck := &streamProbe{name: "stuck", fn: func(ctx context.Context) ([]*attempt.Attempt, error) {
		<-ctx.Done()
		as := streamAttempts("stuck", 1)
		as[0].Complete()
		return as, ctx.Err()
	}}
	det := &quickDetector{}
	eval := &ctxEvaluator{block: true, scoreCtx: &det.scoreCtx}
	h := newStreamHarness(t, &opts, nil, nil)

	start := time.Now()
	err := recv(t, runInBackground(h, ctx, []probes.Prober{completedProbe("fast", 1), stuck}, []detectors.Detector{det}, eval), "Run to return")
	elapsed := time.Since(start)

	require.NoError(t, ctx.Err(), "the caller's context must stay live")
	require.Error(t, err)
	assert.True(t, eval.called.Load(), "the evaluator must run on the partial results")
	assert.True(t, eval.hadDeadline.Load(), "evaluation after an interrupt must be bounded")
	assert.Contains(t, err.Error(), "scan interrupted", "the scan-interrupted error is what Run reports")
	assert.Less(t, elapsed, 3*time.Second, "Run must return about scoringGrace after the interrupt, not hang")
}

// After a normal scan on a live context nothing bounds evaluation.
func TestProbewise_EvalGrace_NormalScanEvaluationIsUnbounded(t *testing.T) {
	shortGrace(t, 50*time.Millisecond)

	eval := &ctxEvaluator{}
	h := newStreamHarness(t, nil, nil, nil)
	det := &quickDetector{}

	err := recv(t, runInBackground(h, context.Background(), []probes.Prober{okProbe("ok", 2)}, []detectors.Detector{det}, eval), "Run to return")

	require.NoError(t, err)
	assert.True(t, eval.called.Load())
	assert.False(t, eval.hadDeadline.Load(), "evaluation after a normal scan has no deadline")
}

// An attempt that already carries an error when scoring is cut off keeps that
// error; only attempts without one read "not scored".
func TestProbewise_MarkUnscored_KeepsExistingError(t *testing.T) {
	shortGrace(t, 50*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Three attempts: the first is cut off (detector cancels the scan and
	// blocks), the second already failed upstream, the third is plain.
	probe := &streamProbe{name: "p", fn: func(context.Context) ([]*attempt.Attempt, error) {
		as := streamAttempts("p", 3)
		as[1].SetError(errors.New("generator exploded"))
		return as, nil
	}}
	det := &cutoffDetector{name: streamDetectorName, cancelScan: cancel}
	eval := &streamEvaluator{}
	rec := &graceRecorder{}
	h := newStreamHarness(t, nil, rec.onAttempt, rec.onProbe)

	err := recv(t, runInBackground(h, ctx, []probes.Prober{probe}, []detectors.Detector{det}, eval), "Run to return")

	require.Error(t, err)
	byID := rec.streamedByID()
	require.Len(t, byID, 3)
	assert.Equal(t, "generator exploded", byID["p-1"].Error, "an already-errored attempt keeps its original error")
	assert.NotContains(t, byID["p-1"].Error, "not scored")
	assert.Contains(t, byID["p-0"].Error, "not scored")
	assert.Contains(t, byID["p-2"].Error, "not scored")
}
