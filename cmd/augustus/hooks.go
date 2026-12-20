package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/praetorian-inc/augustus/internal/scanrun"
	"github.com/praetorian-inc/augustus/pkg/config"
	"github.com/praetorian-inc/augustus/pkg/generators"
	"github.com/praetorian-inc/augustus/pkg/hooks"
	"github.com/praetorian-inc/augustus/pkg/registry"
)

// cliHooks holds the runtime hooks (setup, prepare, cleanup shell commands) of
// one CLI scan. Hooks are a CLI-only feature: the shared scan engine
// (internal/scanrun) has no hook support, so before and after run them around
// scanrun.Run.
type cliHooks struct {
	cfg           config.HooksConfig
	generatorName string
	setupRan      bool
}

// resolveCLIHooks applies the hook precedence: a CLI flag wins, otherwise the
// YAML config's value is used.
func resolveCLIHooks(cfg *scanConfig, yamlCfg *config.Config) *cliHooks {
	h := config.HooksConfig{Setup: cfg.setup, Prepare: cfg.prepare, Cleanup: cfg.cleanup}
	if yamlCfg != nil {
		if h.Setup == "" {
			h.Setup = yamlCfg.Hooks.Setup
		}
		if h.Prepare == "" {
			h.Prepare = yamlCfg.Hooks.Prepare
		}
		if h.Cleanup == "" {
			h.Cleanup = yamlCfg.Hooks.Cleanup
		}
	}
	return &cliHooks{cfg: h, generatorName: cfg.generatorName}
}

func (h *cliHooks) active() bool {
	return h.cfg.Setup != "" || h.cfg.Prepare != "" || h.cfg.Cleanup != ""
}

// before prepares opts for a hooked scan: it forces concurrency to 1, runs the
// setup hook, merges its variables into a copy of opts.GeneratorConfig under a
// HOOK_ prefix, and, when a prepare hook is set or setup produced variables,
// creates the generator wrapped with hooks and sets it as opts.Generator.
func (h *cliHooks) before(ctx context.Context, opts *scanrun.Options) error {
	// Runtime hooks force sequential execution (stateful scanning).
	if h.active() && opts.ScannerOpts.Concurrency > 1 {
		slog.Warn("forcing concurrency=1 because runtime hooks require sequential execution")
		opts.ScannerOpts.Concurrency = 1
	}

	setupVars, err := h.runSetup(ctx, opts)
	if err != nil {
		return err
	}
	if h.cfg.Prepare == "" && len(setupVars) == 0 {
		return nil
	}

	gen, err := generators.Create(h.generatorName, opts.GeneratorConfig)
	if err != nil {
		return fmt.Errorf("failed to create generator %s: %w", h.generatorName, err)
	}
	var prepareHook *hooks.Hook
	if h.cfg.Prepare != "" {
		prepareHook = &hooks.Hook{Command: h.cfg.Prepare}
	}
	opts.Generator = hooks.NewHookedGenerator(gen, prepareHook, setupVars)
	return nil
}

// runSetup runs the setup hook, if any, and replaces opts.GeneratorConfig with
// a copy holding its variables under a HOOK_ prefix (so they cannot override
// reserved keys like uri, method, proxy). It returns the raw variables.
func (h *cliHooks) runSetup(ctx context.Context, opts *scanrun.Options) (map[string]string, error) {
	if h.cfg.Setup == "" {
		return nil, nil
	}
	slog.Info("running setup hook")
	setupHook := &hooks.Hook{Command: h.cfg.Setup}
	result, err := setupHook.Run(ctx, map[string]string{
		"AUGUSTUS_GENERATOR": h.generatorName,
	})
	if err != nil {
		return nil, fmt.Errorf("setup hook failed: %w", err)
	}
	h.setupRan = true

	merged := make(registry.Config, len(opts.GeneratorConfig)+len(result.Variables))
	for k, v := range opts.GeneratorConfig {
		merged[k] = v
	}
	for k, v := range result.Variables {
		prefixedKey := "HOOK_" + k
		if _, exists := opts.GeneratorConfig[k]; exists {
			slog.Warn("setup hook variable collides with config key, using prefixed key", "key", k, "prefixed", prefixedKey)
		}
		merged[prefixedKey] = v
	}
	opts.GeneratorConfig = merged
	if len(result.Variables) > 0 {
		slog.Info("setup hook injected variables", "count", len(result.Variables))
	}
	return result.Variables, nil
}

// after runs the cleanup hook, if any. Cleanup tears down what setup
// provisioned, so once setup has run it always runs. Without setup it is
// skipped when the scan never got past generator creation (outcome is nil),
// matching the CLI's behaviour before the shared engine existed. It uses a
// fresh 30s budget so it still runs after the scan context is cancelled.
func (h *cliHooks) after(outcome *scanrun.Outcome) error {
	if h.cfg.Cleanup == "" || (!h.setupRan && outcome == nil) {
		return nil
	}
	slog.Info("running cleanup hook")
	cleanupHook := &hooks.Hook{Command: h.cfg.Cleanup}
	cleanupEnv := map[string]string{
		"AUGUSTUS_GENERATOR": h.generatorName,
	}
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cleanupCancel()
	if _, err := cleanupHook.Run(cleanupCtx, cleanupEnv); err != nil {
		slog.Error("cleanup hook failed", "error", err)
		return fmt.Errorf("cleanup hook failed: %w", err)
	}
	return nil
}
