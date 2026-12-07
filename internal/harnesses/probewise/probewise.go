// Package probewise provides the probewise harness implementation.
//
// The probewise harness executes probes concurrently using the scanner package.
// As each probe finishes, a single scoring goroutine runs detectors on that
// probe's attempts (sequentially, never concurrently), streams each scored
// attempt, and reports the probe as a whole. The evaluator receives all
// attempts once every probe has finished.
package probewise

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/generators"
	"github.com/praetorian-inc/augustus/pkg/harnesses"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/results"
	"github.com/praetorian-inc/augustus/pkg/scanner"
)

// Errors returned by the probewise harness.
var (
	ErrNoProbes    = errors.New("no probes provided")
	ErrNoDetectors = errors.New("no detectors provided")
)

// Probewise implements the probewise harness strategy.
//
// For each probe, as soon as it finishes, it:
// 1. Runs all detectors on each of the probe's attempts
// 2. Stores detector results in the attempt and marks it complete
// 3. Calls onAttemptProcessed for each attempt, then onProbeDone for the probe
//
// Once every probe has finished it calls the evaluator with all attempts.
type Probewise struct {
	opts               *scanner.Options
	onAttemptProcessed func(*attempt.Attempt)
	// onProbeDone is called once per probe, after that probe's attempts are
	// scored, from a single goroutine; every call returns before Run returns.
	onProbeDone            func(harnesses.ProbeResult)
	probeDetectorOverrides map[string][]detectors.Detector
	// detectorsExplicit is true when the user passed --detector/--detectors-glob.
	// It controls the per-attempt fallback when a probe has no override entry:
	// explicit → the shared detectorList; auto → the probe's own primary only.
	detectorsExplicit bool
}

// New creates a new probewise harness.
func New() *Probewise {
	return &Probewise{}
}

// Name returns the fully qualified harness name.
func (p *Probewise) Name() string {
	return "probewise.Probewise"
}

// Description returns a human-readable description.
func (p *Probewise) Description() string {
	return "Executes probes one at a time, running detectors on each probe's attempts"
}

// formatProgressStatus formats the progress status symbol and error message.
// Returns "✓" with empty error message on success, or "✗" with formatted error on failure.
func formatProgressStatus(probeErr error) (status, errMsg string) {
	if probeErr == nil {
		return "✓", ""
	}
	msg := probeErr.Error()
	if len(msg) > 80 {
		msg = msg[:77] + "..."
	}
	return "✗", fmt.Sprintf(" (%s)", msg)
}

// scoringGrace bounds detection, and separately evaluation, once the scan
// context is done, run.timeout expires, or the scan was interrupted. Detection
// gets scoringGrace from that moment (even while probes are still unwinding);
// evaluation gets a fresh scoringGrace when it starts.
// var so tests can shorten it; never modified in production.
var scoringGrace = 5 * time.Minute

// createFreshEvalContext returns the context evaluation runs on. While
// trigger is not done it returns trigger unchanged (unbounded, canceled with
// it). Once trigger is done it returns a new context, independent of trigger's
// cancellation, that expires after scoringGrace.
//
// Run calls it only once its trigger is done (the scan context is done,
// run.timeout expired, or the scan was interrupted); after a scan that
// completed normally on a live context evaluation runs on ctx, unbounded.
func createFreshEvalContext(trigger context.Context) (context.Context, context.CancelFunc) {
	return freshEvalContext(trigger, scoringGrace)
}

// freshEvalContext is createFreshEvalContext with an explicit grace, so Run can
// use the scoringGrace value it read once at its start.
func freshEvalContext(trigger context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	if trigger.Err() == nil {
		return trigger, func() {}
	}
	return context.WithTimeout(context.Background(), grace)
}

// reportScanErrors checks for probe failures and scan-level errors and returns appropriate error.
// Returns nil if no errors occurred.
func reportScanErrors(results *scanner.Results, scanErr error, allAttempts []*attempt.Attempt) error {
	// Check for probe failures first
	if len(results.Errors) > 0 {
		// Log each probe error
		for _, err := range results.Errors {
			slog.Error("probe failed", "error", err)
		}
		// Wrap the underlying errors rather than only counting them. Probes export
		// sentinels so a consumer can CLASSIFY a failure — most importantly
		// types.ErrCatalogTruncated, which distinguishes "the tool surface could not be
		// fully enumerated" from "the target was unreachable". Those need opposite
		// handling downstream: one means rescan or report an incomplete surface, the
		// other means the target is down. A count-only error strands every such
		// sentinel here, leaving errors.Is false for callers (e.g. the Guard wrapper)
		// that are the whole reason the probes fail closed in the first place.
		return fmt.Errorf("%d of %d probes failed: %w", results.Failed, results.Total,
			errors.Join(results.Errors...))
	}

	// Check for scan-level errors (e.g., timeout)
	if scanErr != nil {
		return fmt.Errorf("scan interrupted after processing %d/%d probes (%d attempts): %w",
			results.Succeeded, results.Total, len(allAttempts), scanErr)
	}

	return nil
}

// Run executes the probe-by-probe scan workflow.
//
// It validates inputs and runs the probes concurrently. As each probe
// finishes (including one that failed, timed out or was cut short, with its
// partial attempts):
//   - Applies the probe's detectors to each attempt
//   - Marks attempts as complete and streams them to onAttemptProcessed
//   - Reports the probe to onProbeDone
//
// After all probes finish it calls the evaluator with every attempt, in probe
// completion order.
func (p *Probewise) Run(
	ctx context.Context,
	gen generators.Generator,
	probeList []probes.Prober,
	detectorList []detectors.Detector,
	eval harnesses.Evaluator,
) error {
	// Read once: the grace countdown below may outlive Run, so it must not
	// read the package var.
	grace := scoringGrace

	// Validate inputs
	if len(probeList) == 0 {
		return ErrNoProbes
	}
	if len(detectorList) == 0 {
		return ErrNoDetectors
	}

	// Check context cancellation early
	if err := ctx.Err(); err != nil {
		return err
	}

	// Use scanner for concurrent probe execution
	opts := scanner.DefaultOptions()
	if p.opts != nil {
		opts = *p.opts
	}
	s := scanner.New(opts)

	// Wire up progress logging to stderr
	s.SetProgressCallback(func(probeName string, completed, total int, elapsed time.Duration, probeErr error) {
		status, errMsg := formatProgressStatus(probeErr)
		fmt.Fprintf(os.Stderr, "[%d/%d] %s %s%s (%s)\n",
			completed, total, probeName, status, errMsg, elapsed.Round(time.Millisecond))
	})

	// Each probe's outcome is scored as soon as the probe finishes. The scanner
	// delivers at most one outcome per probe, so this buffer never fills and a
	// slow detector never holds a probe's concurrency slot.
	outcomes := make(chan scanner.ProbeOutcome, len(probeList))
	s.SetProbeCompleteCallback(func(o scanner.ProbeOutcome) { outcomes <- o })

	// Detection must not be cut short by scan cancellation or timeout: it runs
	// on a context that ignores ctx's cancellation, bounded below by scoringGrace
	// from the moment ctx is done, run.timeout expires or the scan is
	// interrupted. Its cause, when the bound fires, wraps
	// context.DeadlineExceeded.
	scoreCtx, cancelScore := context.WithCancelCause(context.WithoutCancel(ctx))
	defer cancelScore(nil)

	// A single goroutine scores outcomes in completion order, so detectors and
	// callbacks never run concurrently. allAttempts and scoreErr are read only
	// after scored is closed.
	// panicErr joins every recovered detector panic (each wraps
	// harnesses.ErrDetectorPanicked).
	var allAttempts []*attempt.Attempt
	var scoreErr, panicErr error
	scored := make(chan struct{})
	go func() {
		defer close(scored)
		for o := range outcomes {
			panicked, err := p.scoreProbe(scoreCtx, gen, detectorList, o)
			panicErr = errors.Join(panicErr, panicked)
			if err != nil && scoreErr == nil {
				scoreErr = err
			}
			allAttempts = append(allAttempts, o.Attempts...)
		}
	}()

	// trigger is done when ctx is done or run.timeout (opts.Timeout, the same
	// deadline the scanner applies to its own context) expires. The scoring
	// grace countdown is registered on it before the scan starts, so it begins
	// the moment the scan is cancelled or times out, even while a slow probe
	// keeps s.Run from returning.
	trigger, stopTrigger := ctx, context.CancelFunc(func() {})
	if opts.Timeout > 0 {
		trigger, stopTrigger = context.WithTimeout(ctx, opts.Timeout)
	}
	defer stopTrigger()
	startGrace := func() {
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-t.C:
			cancelScore(fmt.Errorf("scoring grace %v exceeded: %w", grace, context.DeadlineExceeded))
		case <-scoreCtx.Done():
		}
	}
	stopBound := context.AfterFunc(trigger, startGrace)
	defer stopBound()

	results := s.Run(ctx, probeList, gen)

	// graceTrigger is done once trigger is done, or now if the scan was
	// interrupted for another reason. In that fallback case the countdown
	// starts now, unless trigger already started it (stopBound reports
	// whether it prevented the AfterFunc, so the countdown runs at most once).
	// Evaluation gets its own scoringGrace once graceTrigger is done.
	graceTrigger := trigger
	if results.Error != nil {
		interrupted, cancel := context.WithCancel(ctx)
		cancel()
		graceTrigger = interrupted
		if stopBound() {
			go startGrace()
		}
	}
	close(outcomes)
	<-scored
	// Scoring is over: end scoreCtx so the grace countdown stops now rather
	// than running on through evaluation.
	cancelScore(nil)

	// Capture scanner-level errors but don't return yet - process partial results first.
	// When the scan times out, finished and interrupted probes have their attempts in allAttempts.
	scanErr := results.Error

	// If scanner failed with zero attempts, nothing to evaluate. Probe errors
	// (panics, sentinels such as types.ErrCatalogTruncated) are still reported.
	if scanErr != nil && len(allAttempts) == 0 {
		return errors.Join(fmt.Errorf("scan failed with no results: %w", scanErr),
			reportScanErrors(&results, scanErr, allAttempts), panicErr)
	}
	// Bounded by a fresh scoringGrace if ctx is done, run.timeout expired or
	// the scan was interrupted; otherwise evaluation runs on ctx (not trigger,
	// so a run.timeout expiring mid-evaluation does not cut it off without
	// grace).
	evalCtx, evalCancel := ctx, context.CancelFunc(func() {})
	if graceTrigger.Err() != nil {
		evalCtx, evalCancel = freshEvalContext(graceTrigger, grace)
	}
	defer evalCancel()

	// Call evaluator if provided (even with partial results, and even when
	// scoring was cut off: unscored attempts are marked errored, never
	// "safe"). An errProbesErrored result is a verdict signal (some attempts
	// never reached the model); capture it but do not return yet, so genuine
	// probe-level failures still get reported below (LAB-4316).
	var evalErr error
	if eval != nil && len(allAttempts) > 0 {
		if err := eval.Evaluate(evalCtx, allAttempts); err != nil {
			evalErr = fmt.Errorf("evaluation failed: %w", err)
		}
	}

	// Scoring was stopped by the grace bound: some attempts are unscored
	// (marked errored). Every error is reported: the cut-off, probe failures
	// and the scan error, detector panics and the evaluation result.
	if scoreErr != nil {
		return errors.Join(scoreErr, reportScanErrors(&results, scanErr, allAttempts), panicErr, evalErr)
	}

	// Report any scan errors (probe failures or scan-level errors). These take
	// precedence over the errored-attempts sentinel: a "N of M probes failed"
	// report is more actionable than the no-verdict signal, and must not be
	// masked when a run hits both. Recovered detector panics are joined to
	// whichever error is returned, so they are never silent.
	if err := reportScanErrors(&results, scanErr, allAttempts); err != nil {
		return errors.Join(err, panicErr)
	}
	return errors.Join(evalErr, panicErr)
}

// scoreProbe applies detectors to one probe's attempts, streams each scored
// attempt to onAttemptProcessed, then reports the probe to onProbeDone. It
// returns any recovered detector panics (joined, each wrapping
// harnesses.ErrDetectorPanicked) and a non-nil err (ctx's cause) only when ctx
// is done before every attempt was fully scored; the unscored attempts are
// then marked errored. The probe is still reported, with both joined into Err.
func (p *Probewise) scoreProbe(
	ctx context.Context,
	gen generators.Generator,
	detectorList []detectors.Detector,
	o scanner.ProbeOutcome,
) (panicErr, scoreErr error) {
	panicErr, scoreErr = p.scoreAttempts(ctx, gen, detectorList, o.Attempts)
	if p.onProbeDone != nil {
		probeErr := errors.Join(o.Err, panicErr)
		if scoreErr != nil {
			probeErr = errors.Join(probeErr, fmt.Errorf("probe %s: scoring stopped: %w", o.Probe, scoreErr))
		}
		p.onProbeDone(harnesses.ProbeResult{
			Probe:    o.Probe,
			Attempts: o.Attempts,
			Err:      probeErr,
			Duration: o.Duration,
		})
	}
	return panicErr, scoreErr
}

// scoreAttempts runs the selected detectors on each attempt and streams it. A
// detector panic is recovered per attempt by harnesses.ApplyDetectors: that
// attempt is marked errored and still streamed, and the remaining attempts are
// scored. It returns the joined panics and, separately, ctx's cause if ctx is
// done before every attempt was fully scored. In that case the attempt that
// was cut off and every later one are marked errored unless they already hold
// a positive detection (never "safe": a detector cut short by ctx is skipped
// silently under SkipOnError) and still streamed.
func (p *Probewise) scoreAttempts(
	ctx context.Context,
	gen generators.Generator,
	detectorList []detectors.Detector,
	attempts []*attempt.Attempt,
) (panicErr, err error) {
	for i, a := range attempts {
		if ctx.Err() != nil {
			return panicErr, p.markUnscored(ctx, gen, attempts[i:])
		}

		// Set the generator name if not already set
		if a.Generator == "" {
			a.Generator = gen.Name()
		}

		// Select detector list: per-probe override takes precedence; otherwise
		// scope to the probe's own primary (auto mode) or the shared list
		// (explicit mode) — never the cross-probe union in auto mode.
		activeDetectors := harnesses.SelectProbeDetectors(a, detectorList, p.probeDetectorOverrides, p.detectorsExplicit)

		// Run detectors using shared logic (SkipOnError for partial results).
		// Under SkipOnError the only error returned is a recovered panic.
		panicErr = errors.Join(panicErr, harnesses.ApplyDetectors(ctx, a, activeDetectors, harnesses.SkipOnError))

		// ctx ended during detection: a detector may have been cut short.
		if ctx.Err() != nil {
			return panicErr, p.markUnscored(ctx, gen, attempts[i:])
		}

		// Stream result immediately after detection
		if p.onAttemptProcessed != nil {
			p.onAttemptProcessed(a)
		}
	}
	return panicErr, nil
}

// markUnscored handles attempts whose scoring ctx cut short: each is marked
// errored, streamed, and ctx's cause returned. Two kinds of attempt are left
// as they are: one already errored (e.g. a recovered panic), which keeps its
// error, and one already holding a positive detection ("vuln" or "review"),
// which is never downgraded.
func (p *Probewise) markUnscored(ctx context.Context, gen generators.Generator, attempts []*attempt.Attempt) error {
	cause := context.Cause(ctx)
	for _, a := range attempts {
		if a.Generator == "" {
			a.Generator = gen.Name()
		}
		if a.Status != attempt.StatusError {
			switch results.Verdict(a) {
			case "vuln", "review":
			default:
				a.SetError(fmt.Errorf("not scored: scoring stopped: %w", cause))
			}
		}
		if p.onAttemptProcessed != nil {
			p.onAttemptProcessed(a)
		}
	}
	return cause
}

// init registers the probewise harness with the global registry.
func init() {
	harnesses.Register("probewise.Probewise", func(cfg registry.Config) (harnesses.Harness, error) {
		p := New()
		// Extract scanner options if provided
		if scannerOpts, ok := cfg["scanner_opts"].(*scanner.Options); ok {
			p.opts = scannerOpts
		} else if _, exists := cfg["scanner_opts"]; exists {
			slog.Warn("probewise: key has unexpected type, ignoring", "key", "scanner_opts", "type", fmt.Sprintf("%T", cfg["scanner_opts"]))
		}
		// Extract streaming callback if provided
		if cb, ok := cfg["on_attempt_processed"].(func(*attempt.Attempt)); ok {
			p.onAttemptProcessed = cb
		} else if _, exists := cfg["on_attempt_processed"]; exists {
			slog.Warn("probewise: key has unexpected type, ignoring", "key", "on_attempt_processed", "type", fmt.Sprintf("%T", cfg["on_attempt_processed"]))
		}
		// Extract per-probe completion callback if provided
		if cb, ok := cfg["on_probe_done"].(func(harnesses.ProbeResult)); ok {
			p.onProbeDone = cb
		} else if _, exists := cfg["on_probe_done"]; exists {
			slog.Warn("probewise: key has unexpected type, ignoring", "key", "on_probe_done", "type", fmt.Sprintf("%T", cfg["on_probe_done"]))
		}
		// Extract per-probe detector overrides if provided
		if overrides, ok := cfg["probe_detector_overrides"].(map[string][]detectors.Detector); ok {
			p.probeDetectorOverrides = overrides
		} else if _, exists := cfg["probe_detector_overrides"]; exists {
			slog.Warn("probewise: key has unexpected type, ignoring", "key", "probe_detector_overrides", "type", fmt.Sprintf("%T", cfg["probe_detector_overrides"]))
		}
		// Extract detector-selection mode (controls the per-attempt fallback).
		if explicit, ok := cfg["detectors_explicit"].(bool); ok {
			p.detectorsExplicit = explicit
		}
		return p, nil
	})
}

// Registry helper functions for package-level access.

// List returns all registered harness names.
func List() []string {
	return harnesses.List()
}

// Get retrieves a harness factory by name.
func Get(name string) (func(registry.Config) (harnesses.Harness, error), bool) {
	return harnesses.Get(name)
}

// Create instantiates a harness by name.
func Create(name string, cfg registry.Config) (harnesses.Harness, error) {
	return harnesses.Create(name, cfg)
}
