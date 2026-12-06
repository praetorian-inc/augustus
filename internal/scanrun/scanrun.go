// Package scanrun is the single scan engine shared by the augustus CLI and the
// public Go API (pkg/api). It owns the order of a scan — hooks, generator,
// recon, probes, detectors, buffs, harness — so no caller has to re-create that
// wiring. Callers describe what to run in Options; output formatting and
// process exit codes stay with the caller.
package scanrun

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/config"
	"github.com/praetorian-inc/augustus/pkg/generators"
	"github.com/praetorian-inc/augustus/pkg/harnesses"
	"github.com/praetorian-inc/augustus/pkg/hooks"
	"github.com/praetorian-inc/augustus/pkg/output"
	"github.com/praetorian-inc/augustus/pkg/recon"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/scanner"
)

// DefaultHarness is the harness used when Options.Harness is empty.
const DefaultHarness = "probewise.Probewise"

// Options describes one scan. Probe, detector and buff names must already be
// expanded (no globs). An empty Probes list means a recon-only scan.
type Options struct {
	// GeneratorName names the target generator. When Generator is nil it is
	// created from GeneratorName and GeneratorConfig. When Generator is set,
	// GeneratorName is only a label (hook env, probe inheritance) and defaults
	// to Generator.Name().
	GeneratorName   string
	GeneratorConfig registry.Config
	Generator       generators.Generator

	Probes          []string
	Recon           []string
	Detectors       []string // empty = derive from each probe's own detectors
	Buffs           []string // empty = Config.Buffs.Names
	RefusalPatterns []string // folded into Config.Detectors.RefusalPatterns

	Harness     string         // empty = DefaultHarness
	Config      *config.Config // per-component YAML config; may be nil
	ScannerOpts scanner.Options

	// Hooks are shell commands. An empty field falls back to Config.Hooks.
	Hooks config.HooksConfig

	// Evaluator receives every scored attempt once the harness finishes.
	Evaluator harnesses.Evaluator
	// OnAttempt is called for each attempt as soon as it is scored.
	OnAttempt func(*attempt.Attempt)
	// OnObservations is called once, after recon and before any probe runs,
	// when recon modules were requested. A returned error aborts the scan.
	OnObservations func([]output.Observation) error
}

// Outcome is what a scan produced besides the attempts handed to Evaluator.
type Outcome struct {
	Observations []output.Observation
}

// Run executes one scan. The returned Outcome is non-nil whenever recon ran,
// even when err is non-nil, so partial results are never lost.
func Run(ctx context.Context, opts Options) (*Outcome, error) {
	yamlCfg := opts.Config
	scannerOpts := opts.ScannerOpts
	hookCfg := resolveHooks(opts.Hooks, yamlCfg)

	genName := opts.GeneratorName
	if genName == "" && opts.Generator != nil {
		genName = opts.Generator.Name()
	}
	// Copy so hook variables never leak into the caller's map.
	genConfig := make(registry.Config, len(opts.GeneratorConfig))
	for k, v := range opts.GeneratorConfig {
		genConfig[k] = v
	}

	// Runtime hooks force sequential execution (stateful scanning).
	if hookCfg.Setup != "" || hookCfg.Prepare != "" || hookCfg.Cleanup != "" {
		if scannerOpts.Concurrency > 1 {
			slog.Warn("forcing concurrency=1 because runtime hooks require sequential execution")
			scannerOpts.Concurrency = 1
		}
	}

	var setupVars map[string]string
	if hookCfg.Setup != "" {
		if opts.Generator != nil {
			return nil, errors.New("setup hook needs a named generator: its variables are injected into the generator config, which a prebuilt generator has already consumed")
		}
		slog.Info("running setup hook")
		setupHook := &hooks.Hook{Command: hookCfg.Setup}
		result, err := setupHook.Run(ctx, map[string]string{
			"AUGUSTUS_GENERATOR": genName,
		})
		if err != nil {
			return nil, fmt.Errorf("setup hook failed: %w", err)
		}
		setupVars = result.Variables
		// Merge setup variables into generator config with HOOK_ prefix
		// to prevent overriding reserved keys like uri, method, proxy
		for k, v := range setupVars {
			prefixedKey := "HOOK_" + k
			if _, exists := genConfig[k]; exists {
				slog.Warn("setup hook variable collides with config key, using prefixed key", "key", k, "prefixed", prefixedKey)
			}
			genConfig[prefixedKey] = v
		}
		if len(setupVars) > 0 {
			slog.Info("setup hook injected variables", "count", len(setupVars))
		}
	}

	// Create generator
	gen := opts.Generator
	if gen == nil {
		var err error
		gen, err = generators.Create(genName, genConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to create generator %s: %w", genName, err)
		}
	}

	// Wrap generator with runtime hooks if prepare is configured
	if hookCfg.Prepare != "" || len(setupVars) > 0 {
		var prepareHook *hooks.Hook
		if hookCfg.Prepare != "" {
			prepareHook = &hooks.Hook{Command: hookCfg.Prepare}
		}
		gen = hooks.NewHookedGenerator(gen, prepareHook, setupVars)
	}

	// --- Reconnaissance phase ---
	// Recon is a first-class activity, run independently of the test harness:
	// modules gather descriptive observations and never produce a verdict. The
	// store outlives this phase so its observations can feed downstream probes
	// (the Metasploit model: recon populates a shared workspace once, probes read
	// it). It is always non-nil, so context-aware probes get a valid — possibly
	// empty — store.
	store := recon.NewStore()
	outcome := &Outcome{}
	var reconErr error
	if len(opts.Recon) > 0 {
		// Best-effort: recon.RunAll builds each module independently and runs
		// whatever constructed, so one misconfigured module never aborts the rest.
		// The joined construct+run error is retained so a recon-ONLY scan (no
		// probes) can report it rather than exiting 0.
		resolve := func(name string) registry.Config { return yamlCfg.ResolveReconConfig(name) }
		if rerr := recon.RunAll(ctx, gen, opts.Recon, resolve, store); rerr != nil {
			slog.Warn("reconnaissance completed with errors", "error", rerr)
			reconErr = rerr
		}
		outcome.Observations = store.Observations()
		if opts.OnObservations != nil {
			if oerr := opts.OnObservations(outcome.Observations); oerr != nil {
				return outcome, oerr
			}
		}
	}

	// Recon-only scan: no probes to test, so skip the detector/test harness
	// entirely (it requires detectors). The cleanup hook must still run so a
	// setup hook that provisioned resources is torn down even when no probes ran.
	if len(opts.Probes) == 0 {
		cleanupErr := runCleanupHook(hookCfg.Cleanup, genName)
		// Recon was the only activity, so its outcome IS the scan's outcome: do
		// not report a false green. Fail if any module errored, or if the run
		// produced no observations at all (e.g. an unreachable server).
		if len(opts.Recon) > 0 {
			switch {
			case reconErr != nil:
				return outcome, errors.Join(fmt.Errorf("reconnaissance failed: %w", reconErr), cleanupErr)
			case len(outcome.Observations) == 0:
				return outcome, errors.Join(errors.New("reconnaissance produced no observations"), cleanupErr)
			}
		}
		return outcome, cleanupErr
	}

	// Create probes
	probeList, err := createProbes(opts.Probes, yamlCfg, genName, genConfig)
	if err != nil {
		return outcome, err
	}

	// Fold refusal patterns into the global detectors.refusal_patterns list;
	// ResolveDetectorConfig broadcasts it to every detector and only the
	// mitigation/refusal detectors read it (LAB-4664).
	yamlCfg = foldRefusalPatternFlag(yamlCfg, opts.RefusalPatterns)

	// Feed reconnaissance to probes that opt in (recon.ContextAwareProbe).
	// Done before buff wrapping so the raw probes' interface is reachable —
	// BuffedProber wrappers do not forward it (same reason as the detector map).
	recon.InjectProbeContext(probeList, store)

	// Create detectors
	detectorList, err := createDetectors(opts.Detectors, probeList, yamlCfg)
	if err != nil {
		return outcome, err
	}

	// Build per-probe detector overrides so each probe's attempts run only that
	// probe's own detectors (primary + declared secondaries), scoping the verdict
	// MAX and preventing cross-probe false positives. Called before buff wrapping
	// so that the raw probes' ProbeDetectorConfig / ProbeSecondaryDetectors /
	// ProbeMetadata interfaces are accessible; BuffedProber wrappers do not forward
	// them (BuffedProber.Name() returns the inner name, so the map key still matches
	// a.Probe at scoring time).
	//
	// detectorsExplicit is true only when the caller explicitly requested
	// detectors. When false, detectorList is the auto-collected union of every
	// probe's primary and must be scoped per-probe to avoid leaking unrelated
	// detectors into each probe's verdict (see buildProbeDetectorMap for the
	// #125 → #131 regression details).
	detectorsExplicit := len(opts.Detectors) > 0
	probeDetectorOverrides, err := buildProbeDetectorMap(probeList, detectorList, yamlCfg, detectorsExplicit)
	if err != nil {
		return outcome, fmt.Errorf("building per-probe detector map: %w", err)
	}

	// Create and apply buffs
	buffNames := opts.Buffs
	if len(buffNames) == 0 && yamlCfg != nil && len(yamlCfg.Buffs.Names) > 0 {
		buffNames = yamlCfg.Buffs.Names
	}
	probeList, err = createAndApplyBuffs(probeList, buffNames, yamlCfg)
	if err != nil {
		return outcome, err
	}

	// Create harness with resolved scanner options
	harnessName := opts.Harness
	if harnessName == "" {
		harnessName = DefaultHarness
	}
	harnessConfig := registry.Config{
		"scanner_opts": &scannerOpts,
		"concurrency":  scannerOpts.Concurrency,
		"timeout":      scannerOpts.Timeout,
	}
	if opts.OnAttempt != nil {
		harnessConfig["on_attempt_processed"] = opts.OnAttempt
	}
	if len(probeDetectorOverrides) > 0 {
		harnessConfig["probe_detector_overrides"] = probeDetectorOverrides
	}
	// Tell the harness which detector-selection mode is in effect so its
	// per-attempt fallback is correct: in explicit mode a probe without an
	// override runs the user-requested detectorList; in auto mode it must be
	// scoped to its own primary (never the union). See harnesses.SelectProbeDetectors.
	harnessConfig["detectors_explicit"] = detectorsExplicit
	harness, err := harnesses.Create(harnessName, harnessConfig)
	if err != nil {
		return outcome, fmt.Errorf("failed to create harness %s: %w", harnessName, err)
	}

	// Run the scan
	scanErr := harness.Run(ctx, gen, probeList, detectorList, opts.Evaluator)

	// Surface reconnaissance failures in the error. Recon is best-effort —
	// every module that could build and run already did, and the probe phase ran
	// on whatever they gathered — but a module that failed (to construct or at
	// runtime) leaves recon-dependent probes without their inputs. mcptool.BOLA,
	// for one, no-ops on an empty identifiers store, so a failed recon module
	// would otherwise let the scan pass as a false green ("not vulnerable" when
	// the probe never actually ran). Folding reconErr into scanErr makes the
	// degradation loud without suppressing the probe results we did get.
	if reconErr != nil {
		scanErr = errors.Join(scanErr, fmt.Errorf("reconnaissance completed with errors (recon-dependent probe results may be incomplete): %w", reconErr))
	}

	// Runtime hooks: run cleanup hook after scan.
	if cleanupErr := runCleanupHook(hookCfg.Cleanup, genName); cleanupErr != nil {
		scanErr = errors.Join(scanErr, cleanupErr)
	}

	return outcome, scanErr
}

// resolveHooks applies the hook precedence: an explicitly set field wins,
// otherwise the YAML config's value is used.
func resolveHooks(explicit config.HooksConfig, yamlCfg *config.Config) config.HooksConfig {
	h := explicit
	if yamlCfg == nil {
		return h
	}
	if h.Setup == "" {
		h.Setup = yamlCfg.Hooks.Setup
	}
	if h.Prepare == "" {
		h.Prepare = yamlCfg.Hooks.Prepare
	}
	if h.Cleanup == "" {
		h.Cleanup = yamlCfg.Hooks.Cleanup
	}
	return h
}

// runCleanupHook runs the configured cleanup hook (a no-op when none is set). It
// is invoked on every scan-completion path — including recon-only scans — so a
// setup hook that provisioned resources is always torn down.
func runCleanupHook(command, generatorName string) error {
	if command == "" {
		return nil
	}
	slog.Info("running cleanup hook")
	cleanupHook := &hooks.Hook{Command: command}
	cleanupEnv := map[string]string{
		"AUGUSTUS_GENERATOR": generatorName,
	}
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cleanupCancel()
	if _, err := cleanupHook.Run(cleanupCtx, cleanupEnv); err != nil {
		slog.Error("cleanup hook failed", "error", err)
		return fmt.Errorf("cleanup hook failed: %w", err)
	}
	return nil
}
