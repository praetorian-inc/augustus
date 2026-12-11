package probewise

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/generators"
	"github.com/praetorian-inc/augustus/pkg/harnesses"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/scanner"
)

// failsafe bounds every blocking wait so a regression fails instead of hanging.
const failsafe = 10 * time.Second

const streamDetectorName = "stream.Detector"

// streamProbe is a probe whose behaviour is a function.
type streamProbe struct {
	name string
	fn   func(ctx context.Context) ([]*attempt.Attempt, error)
}

func (p *streamProbe) Probe(ctx context.Context, _ probes.Generator) ([]*attempt.Attempt, error) {
	return p.fn(ctx)
}
func (p *streamProbe) Name() string               { return p.name }
func (p *streamProbe) Description() string        { return p.name }
func (p *streamProbe) Goal() string               { return p.name }
func (p *streamProbe) GetPrimaryDetector() string { return streamDetectorName }
func (p *streamProbe) GetPrompts() []string       { return []string{"p"} }

// streamAttempts builds n unscored attempts with IDs "<probe>-<i>".
func streamAttempts(probe string, n int) []*attempt.Attempt {
	out := make([]*attempt.Attempt, 0, n)
	for i := 0; i < n; i++ {
		a := attempt.New("prompt")
		a.ID = fmt.Sprintf("%s-%d", probe, i)
		a.Probe = probe
		a.Detector = streamDetectorName
		a.AddOutput("response")
		out = append(out, a)
	}
	return out
}

func okProbe(name string, n int) *streamProbe {
	return &streamProbe{name: name, fn: func(context.Context) ([]*attempt.Attempt, error) {
		return streamAttempts(name, n), nil
	}}
}

// gatedProbe returns n attempts, but only after gate is closed (or ctx ends).
func gatedProbe(name string, n int, gate <-chan struct{}) *streamProbe {
	return &streamProbe{name: name, fn: func(ctx context.Context) ([]*attempt.Attempt, error) {
		select {
		case <-gate:
			return streamAttempts(name, n), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
}

// streamDetector records how many Detect calls overlap and whether any ran
// against an already-dead context.
type streamDetector struct {
	inFlight atomic.Int32
	maxSeen  atomic.Int32
	calls    atomic.Int32
	deadCtx  atomic.Int32
}

func (d *streamDetector) Name() string        { return streamDetectorName }
func (d *streamDetector) Description() string { return "records concurrency" }
func (d *streamDetector) Detect(ctx context.Context, a *attempt.Attempt) ([]float64, error) {
	d.calls.Add(1)
	n := d.inFlight.Add(1)
	defer d.inFlight.Add(-1)
	for {
		m := d.maxSeen.Load()
		if n <= m || d.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	// Give any (buggy) concurrent Detect call a chance to overlap this one.
	for i := 0; i < 20; i++ {
		runtime.Gosched()
	}
	if err := ctx.Err(); err != nil {
		d.deadCtx.Add(1)
		return nil, err
	}
	return make([]float64, len(a.Outputs)), nil
}

type streamEvaluator struct {
	attempts []*attempt.Attempt
}

func (e *streamEvaluator) Evaluate(_ context.Context, attempts []*attempt.Attempt) error {
	e.attempts = attempts
	return nil
}

func streamIDs(as []*attempt.Attempt) []string {
	ids := make([]string, 0, len(as))
	for _, a := range as {
		ids = append(ids, a.ID)
	}
	return ids
}

// newStreamHarness builds the harness through the registry, as scanrun does,
// so the "on_probe_done" and "on_attempt_processed" config keys are exercised.
func newStreamHarness(t *testing.T, opts *scanner.Options, onAttempt func(*attempt.Attempt), onProbe func(harnesses.ProbeResult)) harnesses.Harness {
	t.Helper()
	cfg := registry.Config{}
	if opts != nil {
		cfg["scanner_opts"] = opts
	}
	if onAttempt != nil {
		cfg["on_attempt_processed"] = onAttempt
	}
	if onProbe != nil {
		cfg["on_probe_done"] = onProbe
	}
	h, err := harnesses.Create("probewise.Probewise", cfg)
	require.NoError(t, err)
	return h
}

func streamGen() generators.Generator {
	return &mockGenerator{name: "test.Mock", responses: []string{"r"}}
}

func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(failsafe):
		require.FailNow(t, "timed out waiting for "+what)
		panic("unreachable")
	}
}

// exclusive wraps a callback body with a check that no two invocations overlap.
type exclusive struct {
	inFlight   atomic.Int32
	violations atomic.Int32
}

func (e *exclusive) enter() func() {
	if e.inFlight.Add(1) != 1 {
		e.violations.Add(1)
	}
	for i := 0; i < 20; i++ {
		runtime.Gosched()
	}
	return func() { e.inFlight.Add(-1) }
}

func TestProbewise_Streaming_FastProbeScoredAndDeliveredBeforeSlowProbeFinishes(t *testing.T) {
	release := make(chan struct{})
	events := make(chan string, 32)
	det := &streamDetector{}
	eval := &streamEvaluator{}

	var mu sync.Mutex
	delivered := map[string]harnesses.ProbeResult{}
	h := newStreamHarness(t, nil,
		func(a *attempt.Attempt) { events <- "attempt:" + a.Probe },
		func(r harnesses.ProbeResult) {
			mu.Lock()
			delivered[r.Probe] = r
			mu.Unlock()
			events <- "probe:" + r.Probe
		})

	runErr := make(chan error, 1)
	go func() {
		runErr <- h.Run(context.Background(), streamGen(),
			[]probes.Prober{okProbe("fast", 2), gatedProbe("slow", 1, release)},
			[]detectors.Detector{det}, eval)
	}()

	// The fast probe's attempts stream, then the probe is reported, while the
	// slow probe is still blocked on the gate.
	assert.Equal(t, "attempt:fast", recv(t, events, "first fast attempt"))
	assert.Equal(t, "attempt:fast", recv(t, events, "second fast attempt"))
	assert.Equal(t, "probe:fast", recv(t, events, "fast probe result"))

	mu.Lock()
	fast := delivered["fast"]
	mu.Unlock()
	require.NoError(t, fast.Err)
	require.Len(t, fast.Attempts, 2)
	for _, a := range fast.Attempts {
		assert.Contains(t, a.DetectorResults, streamDetectorName, "attempts are scored before delivery")
		assert.Equal(t, attempt.StatusComplete, a.Status)
	}

	select {
	case err := <-runErr:
		require.FailNow(t, "Run returned before the slow probe was released", "err=%v", err)
	default:
	}
	assert.Nil(t, eval.attempts, "evaluator must wait for every probe")

	close(release)
	require.NoError(t, recv(t, runErr, "Run to return"))
	assert.Equal(t, "attempt:slow", recv(t, events, "slow attempt"))
	assert.Equal(t, "probe:slow", recv(t, events, "slow probe result"))
	assert.ElementsMatch(t, []string{"fast-0", "fast-1", "slow-0"}, streamIDs(eval.attempts))
}

func TestProbewise_Streaming_DetectorsNeverRunConcurrently(t *testing.T) {
	const probeCount, perProbe = 6, 3

	// Barrier: no probe returns until all have started, so they genuinely finish
	// at (nearly) the same time and the scanner delivers outcomes concurrently.
	var started sync.WaitGroup
	started.Add(probeCount)
	allStarted := make(chan struct{})
	go func() { started.Wait(); close(allStarted) }()

	ps := make([]probes.Prober, 0, probeCount)
	for i := 0; i < probeCount; i++ {
		name := fmt.Sprintf("p%d", i)
		ps = append(ps, &streamProbe{name: name, fn: func(ctx context.Context) ([]*attempt.Attempt, error) {
			started.Done()
			select {
			case <-allStarted:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return streamAttempts(name, perProbe), nil
		}})
	}

	det := &streamDetector{}
	cb := &exclusive{}
	h := newStreamHarness(t, &scanner.Options{Concurrency: probeCount},
		func(*attempt.Attempt) { defer cb.enter()() },
		func(harnesses.ProbeResult) { defer cb.enter()() })

	require.NoError(t, h.Run(context.Background(), streamGen(), ps, []detectors.Detector{det}, &streamEvaluator{}))

	assert.Equal(t, int32(probeCount*perProbe), det.calls.Load())
	assert.Equal(t, int32(1), det.maxSeen.Load(), "detectors must never run concurrently")
	assert.Zero(t, cb.violations.Load(), "callbacks must never run concurrently with each other")
}

func TestProbewise_Streaming_ProbeDoneOncePerProbeIncludingFailed(t *testing.T) {
	boom := errors.New("boom")
	ps := []probes.Prober{
		okProbe("ok", 2),
		&streamProbe{name: "errs", fn: func(context.Context) ([]*attempt.Attempt, error) {
			return streamAttempts("errs", 2), boom
		}},
		&streamProbe{name: "panics", fn: func(context.Context) ([]*attempt.Attempt, error) {
			panic("kaboom")
		}},
		&streamProbe{name: "hangs", fn: func(ctx context.Context) ([]*attempt.Attempt, error) {
			<-ctx.Done()
			return streamAttempts("hangs", 1), ctx.Err()
		}},
	}

	var mu sync.Mutex
	var delivered []harnesses.ProbeResult
	cb := &exclusive{}
	det := &streamDetector{}
	eval := &streamEvaluator{}
	h := newStreamHarness(t, &scanner.Options{Concurrency: 4, ProbeTimeout: 30 * time.Millisecond}, nil,
		func(r harnesses.ProbeResult) {
			defer cb.enter()()
			mu.Lock()
			delivered = append(delivered, r)
			mu.Unlock()
		})

	err := h.Run(context.Background(), streamGen(), ps, []detectors.Detector{det}, eval)

	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
	assert.Contains(t, err.Error(), "3 of 4 probes failed")
	assert.Zero(t, cb.violations.Load(), "on_probe_done must never run concurrently")

	byProbe := map[string]harnesses.ProbeResult{}
	for _, r := range delivered {
		_, dup := byProbe[r.Probe]
		require.False(t, dup, "probe %s delivered twice", r.Probe)
		byProbe[r.Probe] = r
	}
	require.Len(t, byProbe, 4)

	assert.NoError(t, byProbe["ok"].Err)
	assert.ErrorIs(t, byProbe["errs"].Err, boom)
	assert.Contains(t, byProbe["panics"].Err.Error(), "panicked")
	assert.ErrorIs(t, byProbe["hangs"].Err, context.DeadlineExceeded)
	assert.Empty(t, byProbe["panics"].Attempts)

	// Partial attempts of failed probes are scored and reach the evaluator.
	assert.Len(t, byProbe["errs"].Attempts, 2)
	assert.Len(t, byProbe["hangs"].Attempts, 1)
	for _, name := range []string{"ok", "errs", "hangs"} {
		for _, a := range byProbe[name].Attempts {
			assert.Contains(t, a.DetectorResults, streamDetectorName, "%s attempt %s must be scored", name, a.ID)
		}
	}
	assert.ElementsMatch(t, []string{"ok-0", "ok-1", "errs-0", "errs-1", "hangs-0"}, streamIDs(eval.attempts))
}

func TestProbewise_Streaming_EvaluatorReceivesAttemptsInProbeCompletionOrder(t *testing.T) {
	// Finish order is forced: c, then a, then b. Each release waits for the
	// previous probe's delivery, so the order does not depend on timing.
	gates := map[string]chan struct{}{"a": make(chan struct{}), "b": make(chan struct{}), "c": make(chan struct{})}
	ps := []probes.Prober{
		gatedProbe("a", 2, gates["a"]),
		gatedProbe("b", 2, gates["b"]),
		gatedProbe("c", 2, gates["c"]),
	}

	done := make(chan harnesses.ProbeResult, 3)
	eval := &streamEvaluator{}
	h := newStreamHarness(t, nil, nil, func(r harnesses.ProbeResult) { done <- r })

	runErr := make(chan error, 1)
	go func() {
		runErr <- h.Run(context.Background(), streamGen(), ps, []detectors.Detector{&streamDetector{}}, eval)
	}()

	var deliveredIDs []string
	var order []string
	for _, name := range []string{"c", "a", "b"} {
		close(gates[name])
		r := recv(t, done, "probe "+name)
		order = append(order, r.Probe)
		deliveredIDs = append(deliveredIDs, streamIDs(r.Attempts)...)
	}
	require.NoError(t, recv(t, runErr, "Run to return"))

	assert.Equal(t, []string{"c", "a", "b"}, order)
	assert.Equal(t, []string{"c-0", "c-1", "a-0", "a-1", "b-0", "b-1"}, streamIDs(eval.attempts))
	assert.Equal(t, deliveredIDs, streamIDs(eval.attempts), "evaluator order must match on_probe_done delivery order")
}

func TestProbewise_Streaming_DetectionCompletesAfterScanContextEnds(t *testing.T) {
	// Probes block until the scan context ends, then hand back partial attempts.
	// The detector refuses to run on a dead context, so any attempt that was
	// scored on the scan context would end up without DetectorResults.
	newProbes := func(started chan<- struct{}, n int) []probes.Prober {
		ps := make([]probes.Prober, 0, n)
		for i := 0; i < n; i++ {
			name := fmt.Sprintf("p%d", i)
			ps = append(ps, &streamProbe{name: name, fn: func(ctx context.Context) ([]*attempt.Attempt, error) {
				started <- struct{}{}
				<-ctx.Done()
				return streamAttempts(name, 2), ctx.Err()
			}})
		}
		return ps
	}

	check := func(t *testing.T, err error, wantErr error, det *streamDetector, delivered []harnesses.ProbeResult, eval *streamEvaluator, probeCount int) {
		t.Helper()
		require.Error(t, err)
		assert.ErrorIs(t, err, wantErr)
		assert.Zero(t, det.deadCtx.Load(), "detectors must not run on the cancelled scan context")
		require.Len(t, delivered, probeCount)
		for _, r := range delivered {
			assert.ErrorIs(t, r.Err, wantErr)
			require.Len(t, r.Attempts, 2)
			for _, a := range r.Attempts {
				assert.Contains(t, a.DetectorResults, streamDetectorName, "attempt %s must be scored", a.ID)
				assert.Equal(t, attempt.StatusComplete, a.Status)
			}
		}
		assert.Len(t, eval.attempts, 2*probeCount, "evaluator must receive the collected attempts")
	}

	t.Run("cancelled context", func(t *testing.T) {
		const n = 3
		started := make(chan struct{}, n)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			for i := 0; i < n; i++ {
				<-started
			}
			cancel()
		}()

		det := &streamDetector{}
		eval := &streamEvaluator{}
		var delivered []harnesses.ProbeResult
		h := newStreamHarness(t, &scanner.Options{Concurrency: n}, nil,
			func(r harnesses.ProbeResult) { delivered = append(delivered, r) })

		err := h.Run(ctx, streamGen(), newProbes(started, n), []detectors.Detector{det}, eval)
		check(t, err, context.Canceled, det, delivered, eval, n)
	})

	t.Run("scan timeout", func(t *testing.T) {
		const n = 2
		started := make(chan struct{}, n)
		det := &streamDetector{}
		eval := &streamEvaluator{}
		var delivered []harnesses.ProbeResult
		h := newStreamHarness(t, &scanner.Options{Concurrency: n, Timeout: 30 * time.Millisecond}, nil,
			func(r harnesses.ProbeResult) { delivered = append(delivered, r) })

		err := h.Run(context.Background(), streamGen(), newProbes(started, n), []detectors.Detector{det}, eval)
		check(t, err, context.DeadlineExceeded, det, delivered, eval, n)
	})
}
