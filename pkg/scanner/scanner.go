package scanner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/metrics"
	"github.com/praetorian-inc/augustus/pkg/retry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// Generator is a type alias for backward compatibility.
// See types.Generator for the canonical interface definition.
type Generator = types.Generator

// Prober is a type alias for backward compatibility.
// See types.Prober for the canonical interface definition.
type Prober = types.Prober

// Scanner executes probes concurrently with configurable limits.
type Scanner struct {
	opts                  Options
	progressCallback      func(probeName string, completed, total int, elapsed time.Duration, err error)
	probeCompleteCallback func(ProbeOutcome)
	metrics               *metrics.Metrics
	legacyMu              sync.Mutex // Deprecated: backs GetMetricsMutex; guards nothing.
}

// ProbeOutcome is what one probe produced. It is passed to the callback set by
// SetProbeCompleteCallback.
type ProbeOutcome struct {
	// Probe is the probe's name.
	Probe string
	// Attempts are the attempts the probe returned (from its final try when
	// retries are enabled), including partial attempts returned with an error
	// or when a timeout or cancellation cut the probe short. They are not yet
	// scored by any detector.
	Attempts []*attempt.Attempt
	// Err is non-nil when the probe failed, panicked, timed out, or was cut
	// short by the overall scan being canceled or timing out.
	Err error
	// Duration is how long the probe ran, including retries.
	Duration time.Duration
}

// errProbePanicked marks an error converted from a panic in Probe. Panics are
// bugs, not transient failures, so they are never retried.
var errProbePanicked = errors.New("panicked")

// Results contains the aggregated results from all probe executions.
type Results struct {
	// Attempts contains all attempts from all probes, including the partial
	// attempts of probes that failed, timed out or were cut short by
	// cancellation, in probe completion order.
	Attempts []*attempt.Attempt

	// Total is the total number of probes executed.
	Total int

	// Succeeded is the number of probes that completed successfully.
	Succeeded int

	// Failed is the number of probes that failed or timed out.
	Failed int

	// Errors contains any errors that occurred during execution.
	Errors []error

	// Error is the overall error if scanner execution failed.
	Error error
}

// New creates a new Scanner with the given options.
func New(opts Options) *Scanner {
	// Initialize metrics if not provided
	m := opts.Metrics
	if m == nil {
		m = &metrics.Metrics{}
	}

	return &Scanner{
		opts:    opts,
		metrics: m,
	}
}

// SetProgressCallback sets a callback function that is invoked after each probe completes.
func (s *Scanner) SetProgressCallback(callback func(probeName string, completed, total int, elapsed time.Duration, err error)) {
	s.progressCallback = callback
}

// SetProbeCompleteCallback sets a callback that is invoked once for every probe
// that Run starts, as soon as that probe finishes: on success, on error, on a
// per-probe timeout, on a panic, and when the overall scan is canceled or times
// out. Every call returns before Run returns.
//
// The callback is called from the probe's goroutine, so the scanner may call it
// concurrently for different probes; it must be safe for concurrent use. A slow
// callback holds that probe's concurrency slot.
func (s *Scanner) SetProbeCompleteCallback(callback func(ProbeOutcome)) {
	s.probeCompleteCallback = callback
}

// GetMetricsMutex returns a pointer to a mutex.
//
// Deprecated: Metrics now synchronizes internally; read via Metrics.SnapshotLocked().
// The returned mutex guards nothing and is retained only for API compatibility.
func (s *Scanner) GetMetricsMutex() *sync.Mutex {
	return &s.legacyMu
}

// Run executes all probes concurrently and returns aggregated results.
//
// Token attribution contract: a given generator instance must be used by at
// most ONE in-flight Run at a time. Run records this run's token usage as a
// delta of the generator's cumulative count; two concurrent Runs sharing a
// generator would cross-attribute that delta (and corrupt conversation state).
func (s *Scanner) Run(ctx context.Context, probes []Prober, gen Generator) Results {
	// Apply overall timeout if configured
	if s.opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.opts.Timeout)
		defer cancel()
	}

	// Initialize results
	results := Results{
		Attempts: make([]*attempt.Attempt, 0),
		Total:    len(probes),
		Errors:   make([]error, 0),
	}

	// Handle empty probe list
	if len(probes) == 0 {
		return results
	}

	// Snapshot the generator's cumulative token count before dispatch so we can
	// record only this run's delta (robust against sequential generator reuse
	// across Runs). This assumes a single in-flight Run per generator — see the
	// attribution contract on Run; concurrent Runs sharing gen would cross-attribute.
	var tokensBefore int64
	reporter, reports := gen.(types.UsageReporter)
	if reports {
		tokensBefore = reporter.AccumulatedTokens()
	}

	// Thread-safe result collection
	var mu sync.Mutex
	completed := 0

	// Create errgroup with concurrency limit
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(s.opts.Concurrency)

	// Execute each probe concurrently
	for _, probe := range probes {
		probe := probe // Capture loop variable

		g.Go(func() error {
			start := time.Now()

			// Apply per-probe timeout if configured
			probeCtx := gctx
			if s.opts.ProbeTimeout > 0 {
				var cancel context.CancelFunc
				probeCtx, cancel = context.WithTimeout(gctx, s.opts.ProbeTimeout)
				defer cancel()
			}

			attempts, err := s.execProbe(probeCtx, probe, gen)
			panicked := errors.Is(err, errProbePanicked)
			// Overall scan cancel/timeout: stop all work. The probe is not counted
			// as succeeded or failed (unless it panicked), but its partial attempts
			// are still recorded and delivered.
			canceled := probeCtx.Err() != nil && gctx.Err() != nil

			// outcome.Err is the error recorded in Results.Errors; progressErr is
			// what the progress callback has always received.
			outcome := ProbeOutcome{Probe: probe.Name(), Attempts: attempts}
			progressErr := err
			switch {
			case panicked:
				outcome.Err = err
			case errors.Is(probeCtx.Err(), context.Canceled):
				outcome.Err = fmt.Errorf("probe %s canceled: %w", probe.Name(), probeCtx.Err())
				progressErr = outcome.Err
			case probeCtx.Err() != nil:
				outcome.Err = fmt.Errorf("probe %s timeout: %w", probe.Name(), probeCtx.Err())
				progressErr = outcome.Err
			case err != nil:
				outcome.Err = fmt.Errorf("probe %s failed: %w", probe.Name(), err)
			}
			outcome.Duration = time.Since(start)
			counted := !canceled || panicked

			// Collect results (thread-safe)
			mu.Lock()
			results.Attempts = append(results.Attempts, attempts...)
			if counted {
				completed++
				if outcome.Err != nil {
					results.Failed++
					results.Errors = append(results.Errors, outcome.Err)
				} else {
					results.Succeeded++
				}
			}
			currentCompleted := completed
			currentTotal := results.Total
			mu.Unlock()

			// Record metrics through the self-synchronizing Metrics mutators.
			// Every delivered attempt is counted, including a failed probe's
			// partial attempts.
			totalAttempts, vulnAttempts := countAttempts(attempts)
			if counted {
				s.metrics.RecordProbeResult(outcome.Err == nil, totalAttempts, vulnAttempts)
			}
			if !counted || outcome.Err != nil {
				s.metrics.AddAttempts(totalAttempts, vulnAttempts)
			}

			// Call callbacks outside of mutex to avoid blocking
			if counted && s.progressCallback != nil {
				s.progressCallback(probe.Name(), currentCompleted, currentTotal, outcome.Duration, progressErr)
			}
			if s.probeCompleteCallback != nil {
				s.probeCompleteCallback(outcome)
			}

			if canceled {
				// Return error to stop other probes
				return gctx.Err()
			}
			// Return nil to continue with other probes even if this one failed
			return nil
		})
	}

	// Wait for all probes to complete
	if err := g.Wait(); err != nil {
		results.Error = err
	}

	// Record this run's token usage as a delta. Wait() establishes a
	// happens-before barrier, so reading AccumulatedTokens() here needs no extra
	// lock; AddTokens takes the Metrics lock. Recorded unconditionally because a
	// partial/errored scan still consumed tokens.
	if reports {
		s.metrics.AddTokens(reporter.AccumulatedTokens() - tokensBefore)
	}

	return results
}

// execProbe runs probe once, or with retries when configured. With retries, the
// returned attempts are those of the final try. A panic in Probe is recovered,
// logged with its stack, and returned as an error ("probe X panicked: v").
func (s *Scanner) execProbe(ctx context.Context, probe Prober, gen Generator) ([]*attempt.Attempt, error) {
	if s.opts.RetryCount <= 0 {
		return safeProbe(ctx, probe, gen)
	}

	// Configure retry with scanner options
	cfg := retry.Config{
		MaxAttempts:  s.opts.RetryCount,
		InitialDelay: s.opts.RetryBackoff,
		MaxDelay:     s.opts.RetryBackoff * 10, // Cap at 10x initial delay
		Multiplier:   1.0,                      // Linear backoff (use configured delay)
		Jitter:       0.1,                      // 10% jitter to avoid thundering herd
		RetryableFunc: func(err error) bool {
			return !errors.Is(err, errProbePanicked)
		},
	}

	var attempts []*attempt.Attempt
	err := retry.Do(ctx, cfg, func() error {
		var probeErr error
		attempts, probeErr = safeProbe(ctx, probe, gen)
		return probeErr
	})
	return attempts, err
}

// safeProbe calls probe.Probe, converting a panic into an error.
func safeProbe(ctx context.Context, probe Prober, gen Generator) (attempts []*attempt.Attempt, err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("probe panicked", "probe", probe.Name(), "panic", r, "stack", string(debug.Stack()))
			attempts = nil
			err = fmt.Errorf("probe %s %w: %v", probe.Name(), errProbePanicked, r)
		}
	}()
	return probe.Probe(ctx, gen)
}

// countAttempts returns how many attempts there are and how many are vulnerable.
func countAttempts(attempts []*attempt.Attempt) (total, vuln int64) {
	for _, att := range attempts {
		total++
		if att.IsVulnerable() {
			vuln++
		}
	}
	return total, vuln
}
