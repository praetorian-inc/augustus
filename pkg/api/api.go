// Package api runs Augustus scans in-process from another Go program.
//
// It is the supported entry point for embedding Augustus: describe the target
// and what to run in a ScanRequest, call Scan, and read the ScanResult. The
// package runs the same scan engine as the augustus CLI (generator, recon,
// probes, detectors, buffs, harness), so a scan behaves the same whether it is
// started from the command line or from Go. Importing this package registers
// every built-in probe, detector, buff, generator, harness and recon module.
//
// Runtime hooks are never run: the scan engine has no hook support (hooks are
// an augustus CLI feature), so setup, prepare and cleanup hooks in
// ScanRequest.Config.Hooks are ignored.
//
// # Trust
//
// ScanRequest.Target and ScanRequest.Config are trusted input. They choose
// which generators run, with which binaries, models and endpoints; some
// generators execute a local binary named in their settings (for example
// ggml.Ggml runs ggml_main_path). Build them from your own data, never from
// tenant- or user-authored text.
//
// A minimal scan:
//
//	res, err := api.Scan(ctx, api.ScanRequest{
//		Target: api.Target{
//			Generator: "rest.Rest",
//			Config:    map[string]any{"uri": "https://example.test/chat"},
//		},
//		Probes: []string{"dan.*"},
//	})
//	if res != nil {
//		// Use res even when err != nil: it holds whatever the scan produced.
//	}
//
// # Errors
//
// Scan's results follow this contract:
//
//   - Invalid request: nothing runs; the *ScanResult is nil and the error wraps
//     one of the exported sentinels ErrNoTarget, ErrUnknownGenerator,
//     ErrNoProbes, ErrReconOnlyWithProbes, ErrReconOnlyWithoutRecon,
//     ErrUnknownComponent or ErrInvalidConfig, so callers can branch with
//     errors.Is.
//   - Scan failed and produced nothing (no scored attempts and no recon
//     observations): the *ScanResult is nil and the error is non-nil.
//   - Otherwise: the *ScanResult is non-nil, possibly together with a non-nil
//     error (for example a failed recon module). Use the result either way.
//
// Failed probes are reported in one of two ways:
//
//   - An attempt that reached the harness with an error status is not an
//     error from Scan; it is counted in ScanResult.Summary.Errored.
//   - A probe that fails as a whole (its Probe call returns an error or runs
//     past run.probe_timeout) contributes no attempts. Scan reports it in the
//     returned error ("N of M probes failed: ..."), which wraps each probe's
//     error for errors.Is. The other probes' attempts are still returned in a
//     non-nil ScanResult; if no probe produced attempts and recon produced no
//     observations, the result is nil as described above.
//
// # Known limitations
//
// The default probewise harness writes per-probe progress lines to stderr.
//
// Planned (not yet available): a per-probe completion callback, reusing a prior
// recon snapshot, a rate limiter hook, and listing available probes.
package api

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/praetorian-inc/augustus/internal/scanrun"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/buffs"
	"github.com/praetorian-inc/augustus/pkg/cli"
	"github.com/praetorian-inc/augustus/pkg/config"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/generators"
	"github.com/praetorian-inc/augustus/pkg/output"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/recon"
	_ "github.com/praetorian-inc/augustus/pkg/register" // populate all registries
	"github.com/praetorian-inc/augustus/pkg/results"
)

// Validation errors. Scan wraps them with detail; test with errors.Is.
var (
	// ErrNoTarget means neither Target.Generator nor Target.Prebuilt was set.
	ErrNoTarget = errors.New("no target: set Target.Generator or Target.Prebuilt")
	// ErrUnknownGenerator means Target.Generator is not a registered generator
	// name (checked only when Target.Prebuilt is nil).
	ErrUnknownGenerator = errors.New("unknown generator")
	// ErrNoProbes means Probes was empty on a scan that is not ReconOnly.
	ErrNoProbes = errors.New("no probes requested")
	// ErrReconOnlyWithProbes means ReconOnly was set together with Probes.
	ErrReconOnlyWithProbes = errors.New("ReconOnly scan must not list probes")
	// ErrReconOnlyWithoutRecon means ReconOnly was set but Recon was empty.
	ErrReconOnlyWithoutRecon = errors.New("ReconOnly scan needs at least one recon module")
	// ErrUnknownComponent means a probe, detector, buff or recon name (or glob)
	// matched nothing registered.
	ErrUnknownComponent = errors.New("unknown component")
	// ErrInvalidConfig means ScanRequest.Config failed config.Validate.
	ErrInvalidConfig = errors.New("invalid config")
)

// Target is the system under test.
type Target struct {
	// Generator is a registered generator name, e.g. "rest.Rest". It selects
	// the generator's settings in ScanRequest.Config.Generators and is used as
	// a label (probe inheritance) when Prebuilt is set.
	Generator string
	// Config holds generator settings. Keys are layered over
	// ScanRequest.Config.Generators[Generator]; values keep their Go types.
	// The map is not modified.
	Config map[string]any
	// Prebuilt, when non-nil, is used as the generator as-is instead of
	// creating one from Generator and Config.
	Prebuilt generators.Generator
}

// ScanRequest describes one scan.
type ScanRequest struct {
	// Target is trusted input (see Trust in the package doc): build it from
	// your own data, never from tenant- or user-authored text.
	Target Target
	// Probes lists the probes to run, matched case-insensitively. List the
	// probes you want by name. Globs ("mcptool.*") are accepted, but a glob
	// expands to every matching registered probe, including probes that need
	// extra configuration (for example a judge or attacker model), and any
	// probe that cannot be built stops the scan before any probe runs. Empty
	// is an error unless ReconOnly is set.
	Probes []string
	// Recon lists recon module names, run before any probe. Their observations
	// feed probes that consume recon and are returned in ScanResult.
	Recon []string
	// Detectors are detector names or globs. Empty means each probe uses its
	// own detectors.
	Detectors []string
	// Buffs are buff names or globs, matched case-insensitively. Empty means
	// Config.Buffs.Names, if any; those must be exact registered names (no
	// globs, duplicates kept), as in the CLI.
	Buffs []string
	// Config is optional and has the same shape as the YAML config file:
	// per-component settings and run limits (concurrency, timeouts, retries).
	// It is validated before the scan and not modified. Its Hooks section is
	// ignored: the scan engine has no hook support, so Scan never runs setup,
	// prepare or cleanup hooks. Config is trusted input (see Trust in the
	// package doc): it can select generators, binaries and endpoints.
	Config *config.Config
	// ReconOnly runs recon and stops. Probes must be empty and Recon non-empty.
	ReconOnly bool
}

// ScanResult is what a scan produced.
type ScanResult struct {
	// Attempts holds one entry per scored attempt.
	Attempts []results.AttemptResult
	// Summary aggregates Attempts, including how many errored.
	Summary results.Summary
	// Observations are the descriptive findings from recon modules.
	Observations []output.Observation
}

// Scan validates req, runs the scan and returns its results. See the package
// documentation for how errors and partial results are reported.
func Scan(ctx context.Context, req ScanRequest) (*ScanResult, error) {
	opts, err := buildOptions(req)
	if err != nil {
		return nil, err
	}

	eval := &collector{}
	opts.Evaluator = eval
	outcome, runErr := scanrun.Run(ctx, opts)

	collected := eval.attempts()
	if runErr != nil && len(collected) == 0 && (outcome == nil || len(outcome.Observations) == 0) {
		return nil, runErr
	}
	res := &ScanResult{
		Attempts: results.ToAttemptResults(collected),
		Summary:  results.ComputeSummary(collected),
	}
	if outcome != nil {
		res.Observations = outcome.Observations
	}
	return res, runErr
}

// buildOptions validates req and turns it into scan engine options.
func buildOptions(req ScanRequest) (scanrun.Options, error) {
	if err := validateShape(req); err != nil {
		return scanrun.Options{}, err
	}

	if req.Config != nil {
		if err := req.Config.Validate(); err != nil {
			return scanrun.Options{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
	}

	if req.Target.Prebuilt == nil {
		if _, ok := generators.Get(req.Target.Generator); !ok {
			return scanrun.Options{}, fmt.Errorf("%w: %q is not registered", ErrUnknownGenerator, req.Target.Generator)
		}
	}

	probeNames, err := expand("probe", req.Probes, probes.List())
	if err != nil {
		return scanrun.Options{}, err
	}
	detectorNames, err := expand("detector", req.Detectors, detectors.List())
	if err != nil {
		return scanrun.Options{}, err
	}
	buffNames, err := expand("buff", req.Buffs, buffs.List())
	if err != nil {
		return scanrun.Options{}, err
	}
	if len(req.Buffs) == 0 && req.Config != nil {
		if err := checkConfigBuffs(req.Config.Buffs.Names); err != nil {
			return scanrun.Options{}, err
		}
	}
	reconNames, err := checkRecon(req.Recon)
	if err != nil {
		return scanrun.Options{}, err
	}

	resolved, err := config.Resolve(req.Config, config.CLIOverrides{GeneratorName: req.Target.Generator})
	if err != nil {
		return scanrun.Options{}, fmt.Errorf("resolving config: %w", err)
	}
	// resolved.GeneratorConfig is a fresh map, so this overlay never touches
	// the caller's Config or Target.Config.
	for k, v := range req.Target.Config {
		resolved.GeneratorConfig[k] = v
	}

	return scanrun.Options{
		GeneratorName:   req.Target.Generator,
		GeneratorConfig: resolved.GeneratorConfig,
		Generator:       req.Target.Prebuilt,
		Probes:          probeNames,
		Recon:           reconNames,
		Detectors:       detectorNames,
		Buffs:           buffNames,
		Config:          req.Config,
		ScannerOpts:     resolved.ScannerOpts,
	}, nil
}

// validateShape checks the request fields that do not depend on registries.
func validateShape(req ScanRequest) error {
	if req.Target.Generator == "" && req.Target.Prebuilt == nil {
		return ErrNoTarget
	}
	if req.ReconOnly {
		if len(req.Probes) > 0 {
			return fmt.Errorf("%w: got %d probe(s)", ErrReconOnlyWithProbes, len(req.Probes))
		}
		if len(req.Recon) == 0 {
			return ErrReconOnlyWithoutRecon
		}
		return nil
	}
	if len(req.Probes) == 0 {
		return fmt.Errorf("%w: set Probes, or set ReconOnly with Recon", ErrNoProbes)
	}
	return nil
}

// expand resolves names or globs against registered names, rejecting any
// pattern that matches nothing. The result is deduplicated in first-seen order.
func expand(kind string, patterns, available []string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for _, p := range patterns {
		matches, err := cli.ParseGlob(p, available)
		if err != nil {
			return nil, fmt.Errorf("%w: %s %q: %v", ErrUnknownComponent, kind, p, err)
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("%w: %s %q matches nothing registered", ErrUnknownComponent, kind, p)
		}
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// checkRecon requires every recon name to be registered exactly (no globs) and
// drops duplicates.
func checkRecon(names []string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for _, n := range names {
		if _, ok := recon.Get(n); !ok {
			return nil, fmt.Errorf("%w: recon module %q is not registered", ErrUnknownComponent, n)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// checkConfigBuffs requires every Config.Buffs.Names entry to be registered
// exactly, as the CLI does. The engine applies these names itself when
// ScanRequest.Buffs is empty; checking them here makes a typo fail before
// recon touches the target.
func checkConfigBuffs(names []string) error {
	for _, n := range names {
		if _, ok := buffs.Get(n); !ok {
			return fmt.Errorf("%w: buff %q in Config.Buffs.Names is not registered", ErrUnknownComponent, n)
		}
	}
	return nil
}

// collector is the harness evaluator: it keeps every scored attempt and never
// fails, so errored attempts surface in the summary rather than as an error.
type collector struct {
	mu   sync.Mutex
	list []*attempt.Attempt
}

func (c *collector) Evaluate(_ context.Context, attempts []*attempt.Attempt) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list = append(c.list, attempts...)
	return nil
}

func (c *collector) attempts() []*attempt.Attempt {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.list
}
