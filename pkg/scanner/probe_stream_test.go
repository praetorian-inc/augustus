package scanner_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/metrics"
	"github.com/praetorian-inc/augustus/pkg/scanner"
)

// fnProbe is a probe whose behaviour is a function, so each test spells out
// exactly what its probes do (and block on) without sleeps.
type fnProbe struct {
	name string
	fn   func(ctx context.Context) ([]*attempt.Attempt, error)
}

func (p *fnProbe) Probe(ctx context.Context, _ scanner.Generator) ([]*attempt.Attempt, error) {
	return p.fn(ctx)
}
func (p *fnProbe) Name() string               { return p.name }
func (p *fnProbe) Description() string        { return p.name }
func (p *fnProbe) Goal() string               { return p.name }
func (p *fnProbe) GetPrimaryDetector() string { return "test.Detector" }
func (p *fnProbe) GetPrompts() []string       { return []string{"p"} }

func newFnProbe(name string, fn func(ctx context.Context) ([]*attempt.Attempt, error)) *fnProbe {
	return &fnProbe{name: name, fn: fn}
}

func atts(ids ...string) []*attempt.Attempt {
	out := make([]*attempt.Attempt, 0, len(ids))
	for _, id := range ids {
		out = append(out, &attempt.Attempt{ID: id})
	}
	return out
}

func attemptIDs(as []*attempt.Attempt) []string {
	ids := make([]string, 0, len(as))
	for _, a := range as {
		ids = append(ids, a.ID)
	}
	return ids
}

// outcomeRecorder collects ProbeOutcomes; the scanner may call it concurrently.
type outcomeRecorder struct {
	mu   sync.Mutex
	list []scanner.ProbeOutcome
}

func (r *outcomeRecorder) record(o scanner.ProbeOutcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list = append(r.list, o)
}

// byProbe fails the test if any probe was delivered more than once.
func (r *outcomeRecorder) byProbe(t *testing.T) map[string]scanner.ProbeOutcome {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	m := make(map[string]scanner.ProbeOutcome, len(r.list))
	for _, o := range r.list {
		_, dup := m[o.Probe]
		require.False(t, dup, "probe %s delivered more than once", o.Probe)
		m[o.Probe] = o
	}
	return m
}

func runWithRecorder(ctx context.Context, opts scanner.Options, ps []scanner.Prober) (scanner.Results, *outcomeRecorder) {
	rec := &outcomeRecorder{}
	s := scanner.New(opts)
	s.SetProbeCompleteCallback(rec.record)
	return s.Run(ctx, ps, &mockGenerator{}), rec
}

// blockUntilDone returns a probe body that reports it started, blocks until its
// context ends, then returns partial attempts together with the context error.
func blockUntilDone(started chan<- string, name string, partial ...string) func(context.Context) ([]*attempt.Attempt, error) {
	return func(ctx context.Context) ([]*attempt.Attempt, error) {
		started <- name
		<-ctx.Done()
		return atts(partial...), ctx.Err()
	}
}

func TestProbeCompleteCallback_OncePerProbeForEachOutcome(t *testing.T) {
	boom := errors.New("boom")
	ps := []scanner.Prober{
		newFnProbe("ok", func(context.Context) ([]*attempt.Attempt, error) { return atts("ok1"), nil }),
		newFnProbe("errors", func(context.Context) ([]*attempt.Attempt, error) { return nil, boom }),
		newFnProbe("panics", func(context.Context) ([]*attempt.Attempt, error) { panic("kaboom") }),
		newFnProbe("hangs", func(ctx context.Context) ([]*attempt.Attempt, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}),
	}

	results, rec := runWithRecorder(context.Background(), scanner.Options{
		Concurrency:  4,
		ProbeTimeout: 30 * time.Millisecond,
	}, ps)

	require.NoError(t, results.Error)
	got := rec.byProbe(t)
	require.Len(t, got, 4)

	assert.NoError(t, got["ok"].Err)
	assert.Equal(t, []string{"ok1"}, attemptIDs(got["ok"].Attempts))

	require.Error(t, got["errors"].Err)
	assert.ErrorIs(t, got["errors"].Err, boom)

	require.Error(t, got["panics"].Err)
	assert.Contains(t, got["panics"].Err.Error(), "panicked")

	require.Error(t, got["hangs"].Err)
	assert.ErrorIs(t, got["hangs"].Err, context.DeadlineExceeded)
	assert.Contains(t, got["hangs"].Err.Error(), "timeout")

	assert.Equal(t, 1, results.Succeeded)
	assert.Equal(t, 3, results.Failed)
	for name, o := range got {
		assert.Equal(t, name, o.Probe)
		assert.GreaterOrEqual(t, o.Duration, time.Duration(0))
	}
}

// Probes queued behind the concurrency limit when the scan is cancelled still
// run (against a dead context) and are still delivered exactly once.
func TestProbeCompleteCallback_OverallCancel_IncludesQueuedProbes(t *testing.T) {
	const total, limit = 5, 2
	started := make(chan string, total)
	ps := make([]scanner.Prober, 0, total)
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("p%d", i)
		ps = append(ps, newFnProbe(name, blockUntilDone(started, name, "partial-"+name)))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Cancel only once the concurrency limit is saturated, so the rest are queued.
		for i := 0; i < limit; i++ {
			<-started
		}
		cancel()
	}()

	results, rec := runWithRecorder(ctx, scanner.Options{Concurrency: limit}, ps)

	require.ErrorIs(t, results.Error, context.Canceled)
	got := rec.byProbe(t)
	require.Len(t, got, total, "every probe, queued or running, must be delivered")
	for name, o := range got {
		assert.ErrorIs(t, o.Err, context.Canceled, name)
		assert.Equal(t, []string{"partial-" + name}, attemptIDs(o.Attempts), name)
	}
	assert.Len(t, results.Attempts, total, "partial attempts of cancelled probes are kept")
	assert.Zero(t, results.Succeeded)
	assert.Zero(t, results.Failed, "probes cut short by cancellation are not counted as failed")
}

func TestProbeCompleteCallback_OverallTimeout_IncludesQueuedProbes(t *testing.T) {
	const total = 4
	started := make(chan string, total)
	ps := make([]scanner.Prober, 0, total)
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("p%d", i)
		ps = append(ps, newFnProbe(name, blockUntilDone(started, name, "partial-"+name)))
	}

	results, rec := runWithRecorder(context.Background(), scanner.Options{
		Concurrency: 1,
		Timeout:     30 * time.Millisecond,
	}, ps)

	require.ErrorIs(t, results.Error, context.DeadlineExceeded)
	got := rec.byProbe(t)
	require.Len(t, got, total)
	for name, o := range got {
		assert.ErrorIs(t, o.Err, context.DeadlineExceeded, name)
		assert.Equal(t, []string{"partial-" + name}, attemptIDs(o.Attempts), name)
	}
	assert.Len(t, results.Attempts, total)
}

func TestScanner_Run_ProbePanic_IsRecovered(t *testing.T) {
	var progress sync.Map // probe name -> error passed to the progress callback
	ps := []scanner.Prober{
		newFnProbe("good", func(context.Context) ([]*attempt.Attempt, error) { return atts("g"), nil }),
		newFnProbe("bad", func(context.Context) ([]*attempt.Attempt, error) {
			// Genuine runtime error (index out of range), not panic(string).
			s := make([]int, 0)
			_ = s[len(s)]
			return nil, nil
		}),
	}

	s := scanner.New(scanner.Options{Concurrency: 2})
	s.SetProgressCallback(func(name string, _, _ int, _ time.Duration, err error) {
		progress.Store(name, err)
	})
	rec := &outcomeRecorder{}
	s.SetProbeCompleteCallback(rec.record)

	results := s.Run(context.Background(), ps, &mockGenerator{})

	require.NoError(t, results.Error, "a probe panic must not abort the scan")
	assert.Equal(t, 1, results.Succeeded)
	assert.Equal(t, 1, results.Failed, "panicked probe counts as failed")
	require.Len(t, results.Errors, 1)
	assert.Contains(t, results.Errors[0].Error(), "panicked")
	assert.Contains(t, results.Errors[0].Error(), "bad")
	assert.Equal(t, []string{"g"}, attemptIDs(results.Attempts))

	bad, ok := progress.Load("bad")
	require.True(t, ok, "progress callback must fire for the panicked probe")
	require.Error(t, bad.(error))
	assert.Contains(t, bad.(error).Error(), "panicked")
	_, ok = progress.Load("good")
	assert.True(t, ok)

	got := rec.byProbe(t)
	require.Len(t, got, 2)
	assert.Contains(t, got["bad"].Err.Error(), "panicked")
	assert.Empty(t, got["bad"].Attempts)
}

func TestScanner_Run_ProbePanic_IsNotRetried(t *testing.T) {
	var calls atomic.Int32
	ps := []scanner.Prober{
		newFnProbe("bad", func(context.Context) ([]*attempt.Attempt, error) {
			calls.Add(1)
			panic("deterministic bug")
		}),
	}
	results, _ := runWithRecorder(context.Background(), scanner.Options{
		Concurrency:  1,
		RetryCount:   3,
		RetryBackoff: time.Millisecond,
	}, ps)

	assert.Equal(t, int32(1), calls.Load(), "a panic is a bug, not a transient failure")
	assert.Equal(t, 1, results.Failed)
}

func TestScanner_Run_PartialAttemptsKept(t *testing.T) {
	boom := errors.New("boom")

	t.Run("probe returns attempts together with an error", func(t *testing.T) {
		ps := []scanner.Prober{
			newFnProbe("partial", func(context.Context) ([]*attempt.Attempt, error) { return atts("a1", "a2"), boom }),
		}
		results, rec := runWithRecorder(context.Background(), scanner.Options{Concurrency: 1}, ps)

		require.NoError(t, results.Error)
		assert.Equal(t, 1, results.Failed)
		assert.Equal(t, []string{"a1", "a2"}, attemptIDs(results.Attempts))
		o := rec.byProbe(t)["partial"]
		assert.ErrorIs(t, o.Err, boom)
		assert.Equal(t, []string{"a1", "a2"}, attemptIDs(o.Attempts))
	})

	t.Run("per-probe timeout keeps partial attempts", func(t *testing.T) {
		started := make(chan string, 1)
		ps := []scanner.Prober{
			newFnProbe("slow", blockUntilDone(started, "slow", "s1", "s2")),
			newFnProbe("fine", func(context.Context) ([]*attempt.Attempt, error) { return atts("f1"), nil }),
		}
		results, rec := runWithRecorder(context.Background(), scanner.Options{
			Concurrency:  2,
			ProbeTimeout: 30 * time.Millisecond,
		}, ps)

		require.NoError(t, results.Error)
		assert.Equal(t, 1, results.Succeeded)
		assert.Equal(t, 1, results.Failed)
		assert.ElementsMatch(t, []string{"s1", "s2", "f1"}, attemptIDs(results.Attempts))
		o := rec.byProbe(t)["slow"]
		assert.ErrorIs(t, o.Err, context.DeadlineExceeded)
		assert.Equal(t, []string{"s1", "s2"}, attemptIDs(o.Attempts))
	})

	t.Run("overall cancel keeps partial attempts", func(t *testing.T) {
		started := make(chan string, 1)
		ps := []scanner.Prober{newFnProbe("cut", blockUntilDone(started, "cut", "c1", "c2"))}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-started
			cancel()
		}()

		results, rec := runWithRecorder(ctx, scanner.Options{Concurrency: 1}, ps)

		require.ErrorIs(t, results.Error, context.Canceled)
		assert.Equal(t, []string{"c1", "c2"}, attemptIDs(results.Attempts))
		o := rec.byProbe(t)["cut"]
		assert.ErrorIs(t, o.Err, context.Canceled)
		assert.Equal(t, []string{"c1", "c2"}, attemptIDs(o.Attempts))
	})
}

func TestScanner_Run_Retry_KeepsAttemptsOfFinalTryOnly(t *testing.T) {
	boom := errors.New("transient")
	opts := scanner.Options{Concurrency: 1, RetryCount: 3, RetryBackoff: time.Millisecond}

	t.Run("eventual success", func(t *testing.T) {
		var calls atomic.Int32
		ps := []scanner.Prober{
			newFnProbe("flaky", func(context.Context) ([]*attempt.Attempt, error) {
				if calls.Add(1) == 1 {
					return atts("try1-partial"), boom
				}
				return atts("try2-a", "try2-b"), nil
			}),
		}
		results, rec := runWithRecorder(context.Background(), opts, ps)

		assert.Equal(t, 1, results.Succeeded)
		assert.Equal(t, []string{"try2-a", "try2-b"}, attemptIDs(results.Attempts))
		o := rec.byProbe(t)["flaky"]
		assert.NoError(t, o.Err)
		assert.Equal(t, []string{"try2-a", "try2-b"}, attemptIDs(o.Attempts))
	})

	t.Run("every try fails", func(t *testing.T) {
		var calls atomic.Int32
		ps := []scanner.Prober{
			newFnProbe("down", func(context.Context) ([]*attempt.Attempt, error) {
				return atts(fmt.Sprintf("try%d", calls.Add(1))), boom
			}),
		}
		results, rec := runWithRecorder(context.Background(), opts, ps)

		assert.Equal(t, int32(3), calls.Load())
		assert.Equal(t, 1, results.Failed)
		assert.Equal(t, []string{"try3"}, attemptIDs(results.Attempts))
		assert.Equal(t, []string{"try3"}, attemptIDs(rec.byProbe(t)["down"].Attempts))
	})
}

func TestScanner_Run_Metrics_CountPartialAttempts(t *testing.T) {
	score := func(id string, s float64) *attempt.Attempt {
		a := attempt.New(id)
		a.AddScore(s)
		return a
	}

	t.Run("failed probe's partial attempts", func(t *testing.T) {
		m := &metrics.Metrics{}
		ps := []scanner.Prober{
			newFnProbe("ok", func(context.Context) ([]*attempt.Attempt, error) {
				return []*attempt.Attempt{score("a", 0.1), score("b", 0.9)}, nil
			}),
			newFnProbe("partial", func(context.Context) ([]*attempt.Attempt, error) {
				return []*attempt.Attempt{score("c", 0.9), score("d", 0.2)}, errors.New("boom")
			}),
		}
		results, _ := runWithRecorder(context.Background(), scanner.Options{Concurrency: 2, Metrics: m}, ps)
		require.NoError(t, results.Error)

		snap := m.SnapshotLocked()
		assert.Equal(t, int64(2), snap.ProbesTotal)
		assert.Equal(t, int64(1), snap.ProbesSucceeded)
		assert.Equal(t, int64(1), snap.ProbesFailed)
		assert.Equal(t, int64(4), snap.AttemptsTotal, "partial attempts of the failed probe are counted")
		assert.Equal(t, int64(2), snap.AttemptsVuln)
		assert.Len(t, results.Attempts, 4)
	})

	t.Run("probe cut short by cancel", func(t *testing.T) {
		m := &metrics.Metrics{}
		started := make(chan string, 1)
		cut := newFnProbe("cut", func(ctx context.Context) ([]*attempt.Attempt, error) {
			started <- "cut"
			<-ctx.Done()
			return []*attempt.Attempt{score("x", 0.9), score("y", 0.0)}, ctx.Err()
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-started
			cancel()
		}()

		_, _ = runWithRecorder(ctx, scanner.Options{Concurrency: 1, Metrics: m}, []scanner.Prober{cut})

		snap := m.SnapshotLocked()
		assert.Equal(t, int64(2), snap.AttemptsTotal)
		assert.Equal(t, int64(1), snap.AttemptsVuln)
		assert.Zero(t, snap.ProbesTotal, "a probe cut short by cancel is not a completed probe")
	})
}
