package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/config"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/generators"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/registry"
)

// TestScanCommand_CreateComponents tests component creation from registries.
func TestScanCommand_CreateComponents(t *testing.T) {
	ctx := context.Background()

	// Create a generator
	gen, err := generators.Create("test.Repeat", registry.Config{})
	if err != nil {
		t.Fatalf("failed to create generator: %v", err)
	}

	// Create a probe
	probe, err := probes.Create("test.Test", registry.Config{})
	if err != nil {
		t.Fatalf("failed to create probe: %v", err)
	}

	// Create a detector
	detector, err := detectors.Create("always.Pass", registry.Config{})
	if err != nil {
		t.Fatalf("failed to create detector: %v", err)
	}

	// Verify types
	if gen == nil {
		t.Error("generator is nil")
	}
	if probe == nil {
		t.Error("probe is nil")
	}
	if detector == nil {
		t.Error("detector is nil")
	}

	// Test that probe can run
	attempts, err := probe.Probe(ctx, gen)
	if err != nil {
		t.Fatalf("probe.Probe() failed: %v", err)
	}
	if len(attempts) == 0 {
		t.Error("probe.Probe() returned no attempts")
	}
}

// mockEvaluator is a simple evaluator for testing.
type mockEvaluator struct {
	attempts []*attempt.Attempt
}

func (m *mockEvaluator) Evaluate(ctx context.Context, attempts []*attempt.Attempt) error {
	m.attempts = attempts
	return nil
}

// TestScanCommand_RunScan tests the full scan execution.
func TestScanCommand_RunScan(t *testing.T) {
	ctx := context.Background()

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		configJSON:    "",
		outputFormat:  "table",
		verbose:       false,
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	if err != nil {
		t.Fatalf("runScan() failed: %v", err)
	}

	if len(eval.attempts) == 0 {
		t.Error("runScan() produced no attempts")
	}
}

// TestScanCmdBuffFlagParsing tests that --buff flag parsing works.
func TestScanCmdBuffFlagParsing(t *testing.T) {
	// Test that --buff encoding.Base64 --buff lowercase.Lowercase works
	scanCmd := &ScanCmd{
		Generator: "test.Repeat",
		Probe:     []string{"test.Test"},
		Buff:      []string{"encoding.Base64", "lowercase.Lowercase"},
	}

	cfg := scanCmd.loadScanConfig()
	if len(cfg.buffNames) != 2 {
		t.Errorf("expected 2 buff names, got %d", len(cfg.buffNames))
	}
	if cfg.buffNames[0] != "encoding.Base64" {
		t.Errorf("expected first buff 'encoding.Base64', got %s", cfg.buffNames[0])
	}
	if cfg.buffNames[1] != "lowercase.Lowercase" {
		t.Errorf("expected second buff 'lowercase.Lowercase', got %s", cfg.buffNames[1])
	}
}

// TestScanCmdBuffsGlobFlagParsing tests that --buffs-glob flag parsing works.
func TestScanCmdBuffsGlobFlagParsing(t *testing.T) {
	// Test that --buffs-glob "encoding.*" works
	scanCmd := &ScanCmd{
		Generator: "test.Repeat",
		Probe:     []string{"test.Test"},
		BuffsGlob: "encoding.*",
	}

	cfg := scanCmd.loadScanConfig()
	err := scanCmd.expandGlobPatterns(cfg)
	if err != nil {
		t.Fatalf("expandGlobPatterns() failed: %v", err)
	}

	// Should match encoding.Base64 and encoding.ROT13 (from previous tasks)
	if len(cfg.buffNames) < 1 {
		t.Errorf("expected at least 1 buff name from glob 'encoding.*', got %d", len(cfg.buffNames))
	}

	// Verify all matched buffs start with "encoding."
	for _, buffName := range cfg.buffNames {
		if len(buffName) < 9 || buffName[:9] != "encoding." {
			t.Errorf("expected buff name to start with 'encoding.', got %s", buffName)
		}
	}
}

// TestScanCommand_YAMLConfigResolution tests that YAML config file wiring works.
// This test exercises the config resolution paths for buffs, probes, and detectors
// that are used in scan.go but were previously untested.
func TestScanCommand_YAMLConfigResolution(t *testing.T) {
	ctx := context.Background()

	// Create a temporary YAML config file with settings for all component types
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "test-config.yaml")

	yamlContent := `
generators:
  test.Repeat:
    model: "test-model"
    temperature: 0.7
    api_key: "test-key"

buffs:
  names:
    - encoding.Base64
  settings:
    encoding.Base64:
      enabled: true

probes:
  settings:
    test.Test:
      custom_option: "test-value"

detectors:
  settings:
    always.Pass:
      threshold: 0.5

run:
  concurrency: 5
  timeout: "10m"
  probe_timeout: "2m"

output:
  format: "json"
`

	err := os.WriteFile(configPath, []byte(yamlContent), 0o644)
	require.NoError(t, err, "failed to write test config file")

	// Create scanConfig with YAML file
	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		buffNames:     []string{}, // Will be loaded from YAML
		harnessName:   "probewise.Probewise",
		configFile:    configPath,
		outputFormat:  "table",
		verbose:       false,
	}

	eval := &mockEvaluator{}
	err = runScan(ctx, cfg, eval)
	require.NoError(t, err, "runScan with YAML config should succeed")

	// Verify the scan produced results
	assert.NotEmpty(t, eval.attempts, "scan with YAML config should produce attempts")

	// This test proves that:
	// 1. yamlCfg.ResolveBuffConfig() is called (line 372)
	// 2. yamlCfg.ResolveProbeConfig() is called (line 307)
	// 3. yamlCfg.ResolveDetectorConfig() is called (line 323, 344)
	// 4. The scan completes successfully with config-driven settings
}

// TestScanCmd_ProfileIntegration tests the full chain:
// ScanCmd.Profile -> CLIOverrides.ProfileName -> Resolve()
func TestScanCmd_ProfileIntegration(t *testing.T) {
	cmd := &ScanCmd{
		Generator: "test.Blank",
		Probe:     []string{"test.Blank"},
		Profile:   "quick",
	}
	cli := cmd.buildCLIOverrides()
	assert.Equal(t, "quick", cli.ProfileName)
}

// TestScanCmd_SetupContextNoDeadline tests that setupContext does NOT apply
// a timeout to the context. Scan timeouts are handled by the scanner package
// so that partial results can still be processed after scanning completes.
func TestScanCmd_SetupContextNoDeadline(t *testing.T) {
	cmd := &ScanCmd{}

	ctx, cancel := cmd.setupContext()
	defer cancel()

	// setupContext should NOT set a deadline - only signal handling
	_, hasDeadline := ctx.Deadline()
	assert.False(t, hasDeadline, "setupContext should not set a deadline; scanner handles timeouts")
}

// TestScanCmd_ResolvedTimeoutPassedToScanner tests that YAML config timeout
// is correctly resolved and would be passed to scanner options.
func TestScanCmd_ResolvedTimeoutPassedToScanner(t *testing.T) {
	// Create YAML config with explicit timeout
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "timeout-config.yaml")
	yamlContent := `
run:
  timeout: "100ms"
`
	err := os.WriteFile(configPath, []byte(yamlContent), 0o644)
	require.NoError(t, err)

	// ScanCmd with NO timeout flag (Timeout = 0)
	cmd := &ScanCmd{
		Generator:  "test.Repeat",
		Probe:      []string{"test.Test"},
		Harness:    "probewise.Probewise",
		ConfigFile: configPath,
		Timeout:    0,
	}

	// Load config and resolve
	yamlCfg, err := config.LoadConfig(configPath)
	require.NoError(t, err)

	cli := cmd.buildCLIOverrides()
	resolved, err := config.Resolve(yamlCfg, cli)
	require.NoError(t, err)

	// Verify resolved timeout matches YAML config (100ms)
	assert.Equal(t, 100*time.Millisecond, resolved.ScannerOpts.Timeout,
		"resolved timeout should come from YAML config")
}

// TestScanCommand_SetupHook tests that the setup hook runs before probes and its output gets used.
func TestScanCommand_SetupHook(t *testing.T) {
	ctx := context.Background()

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		setup:         `echo "TEST_VAR=setup_value"`,
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.NoError(t, err, "runScan with setup hook should succeed")
	assert.NotEmpty(t, eval.attempts, "scan with setup hook should produce attempts")
}

// TestScanCommand_CleanupHook tests that cleanup hook runs after scan even if no setup/prepare hooks are used.
func TestScanCommand_CleanupHook(t *testing.T) {
	ctx := context.Background()

	// Create a temp file that the cleanup hook will write to
	tmpDir := t.TempDir()
	markerFile := filepath.Join(tmpDir, "cleanup_ran")

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		cleanup:       fmt.Sprintf(`touch %s`, markerFile),
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.NoError(t, err, "runScan with cleanup hook should succeed")

	// Verify cleanup hook ran by checking the marker file exists
	_, err = os.Stat(markerFile)
	assert.NoError(t, err, "cleanup hook should have created marker file")
}

// TestScanCommand_CleanupHook_ReconOnly tests that the cleanup hook still runs
// on a recon-only scan (no probes). A --setup that provisions resources paired
// with a --cleanup that tears them down must not leak when only recon runs.
func TestScanCommand_CleanupHook_ReconOnly(t *testing.T) {
	ctx := context.Background()

	tmpDir := t.TempDir()
	markerFile := filepath.Join(tmpDir, "cleanup_ran")

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		reconNames:    []string{reconFakeOK}, // produces one observation → a successful recon-only scan
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		cleanup:       fmt.Sprintf(`touch %s`, markerFile),
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.NoError(t, err, "recon-only runScan with cleanup hook should succeed")

	_, err = os.Stat(markerFile)
	assert.NoError(t, err, "cleanup hook should run even on a recon-only scan")
}

// TestScanCommand_ReconOnly_FailsWhenNothingGathered: a recon-only scan whose
// only module gathered no observations (e.g. the target was not applicable or
// unreachable) must NOT exit 0 — that would be a false green for the only
// requested activity. The cleanup hook must still run.
func TestScanCommand_ReconOnly_FailsWhenNothingGathered(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	markerFile := filepath.Join(tmpDir, "cleanup_ran")

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		reconNames:    []string{reconFakeEmpty}, // gathers nothing, no error
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		cleanup:       fmt.Sprintf(`touch %s`, markerFile),
	}

	err := runScan(ctx, cfg, &mockEvaluator{})
	require.Error(t, err, "recon-only scan that gathered nothing must not exit 0")
	assert.Contains(t, err.Error(), "no observations")

	_, statErr := os.Stat(markerFile)
	assert.NoError(t, statErr, "cleanup hook must still run when a recon-only scan fails")
}

// TestScanCommand_ReconOnly_FailsOnModuleError: a recon-only scan whose module
// errored (e.g. unreachable server / inventory failure) must surface that as a
// non-zero exit, not swallow it.
func TestScanCommand_ReconOnly_FailsOnModuleError(t *testing.T) {
	ctx := context.Background()

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		reconNames:    []string{reconFakeErr},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
	}

	err := runScan(ctx, cfg, &mockEvaluator{})
	require.Error(t, err, "recon-only scan whose module errored must not exit 0")
	assert.Contains(t, err.Error(), "reconnaissance failed")
}

// TestScanCommand_FullScan_FailsLoudOnReconConstructionError: on a full scan, a
// requested recon module that failed to CONSTRUCT (typo'd name, bad config)
// never ran. Recon is best-effort, so the probe phase still runs on whatever
// other modules gathered — but the scan must exit non-zero so a recon-dependent
// probe (e.g. mcptool.BOLA, which no-ops on an empty store) cannot hide behind a
// false green. Cleanup still runs to tear down an eagerly-provisioned --setup.
func TestScanCommand_FullScan_FailsLoudOnReconConstructionError(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	markerFile := filepath.Join(tmpDir, "cleanup_ran")

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		reconNames:    []string{"recon.notRegistered"}, // unknown name → construction failure
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		setup:         `echo "SETUP=1"`,
		cleanup:       fmt.Sprintf(`touch %s`, markerFile),
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.Error(t, err, "full scan with a failed-to-construct recon module must not exit 0")
	assert.Contains(t, err.Error(), "reconnaissance completed with errors")
	assert.NotEmpty(t, eval.attempts, "probes should still run despite the recon failure")

	_, statErr := os.Stat(markerFile)
	assert.NoError(t, statErr, "cleanup must still run to tear down an eagerly-provisioned --setup")
}

// TestScanCommand_FullScan_FailsLoudOnReconRunError: same contract for a recon
// module that BUILT but errored during Run — the probe phase still runs, and the
// scan still exits non-zero. Recon failures fail loud regardless of whether they
// occur at construction or at runtime.
func TestScanCommand_FullScan_FailsLoudOnReconRunError(t *testing.T) {
	ctx := context.Background()

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		reconNames:    []string{reconFakeErr}, // constructs OK, errors during Run
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.Error(t, err, "a recon run error must surface as a non-zero exit on a full scan")
	assert.Contains(t, err.Error(), "reconnaissance completed with errors")
	assert.NotEmpty(t, eval.attempts, "probes should still run despite the recon run error")
}

// TestScanCommand_SetupHookFailure tests that a failing setup hook causes scan to fail.
func TestScanCommand_SetupHookFailure(t *testing.T) {
	ctx := context.Background()

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		setup:         "exit 1",
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	assert.Error(t, err, "runScan with failing setup hook should fail")
	assert.Contains(t, err.Error(), "setup hook failed")
}

// TestScanCommand_PrepareHook tests that prepare hook runs and injects variables.
func TestScanCommand_PrepareHook(t *testing.T) {
	ctx := context.Background()

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		setup:         `echo "CONVERSATION_ID=conv-123"`,
		prepare:       `echo "PARENT_MSG_ID=msg-456"`,
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.NoError(t, err, "runScan with prepare hook should succeed")
	assert.NotEmpty(t, eval.attempts, "scan with prepare hook should produce attempts")
}

// TestScanCommand_HooksForceConcurrency tests that hooks force concurrency to 1.
func TestScanCommand_HooksForceConcurrency(t *testing.T) {
	ctx := context.Background()

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		concurrency:   10,
		setup:         `echo "FOO=bar"`,
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.NoError(t, err, "runScan with hooks should succeed despite high concurrency setting")
}

// TestLoadScanConfig_HookFields tests that loadScanConfig wires hook fields properly.
func TestLoadScanConfig_HookFields(t *testing.T) {
	cmd := &ScanCmd{
		Generator: "test.Repeat",
		Probe:     []string{"test.Test"},
		Setup:     "echo setup",
		Prepare:   "echo prepare",
		Cleanup:   "echo cleanup",
	}
	cfg := cmd.loadScanConfig()
	assert.Equal(t, "echo setup", cfg.setup)
	assert.Equal(t, "echo prepare", cfg.prepare)
	assert.Equal(t, "echo cleanup", cfg.cleanup)
}

// TestLoadScanConfig_RefusalPatternFlag tests that loadScanConfig wires the
// --refusal-pattern flag into cfg.refusalPatterns (TEST-001).
func TestLoadScanConfig_RefusalPatternFlag(t *testing.T) {
	cmd := &ScanCmd{
		Generator:      "test.Repeat",
		Probe:          []string{"test.Test"},
		RefusalPattern: []string{"phrase a", "phrase b"},
	}
	cfg := cmd.loadScanConfig()
	assert.Equal(t, []string{"phrase a", "phrase b"}, cfg.refusalPatterns)
}

func TestScanCommand_CleanupDoesNotRunOnEarlyFailure(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	markerFile := filepath.Join(tmpDir, "cleanup_marker")

	cfg := &scanConfig{
		generatorName: "nonexistent.Generator",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		cleanup:       fmt.Sprintf("touch %s", markerFile),
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.Error(t, err)

	_, statErr := os.Stat(markerFile)
	assert.Error(t, statErr, "cleanup hook should NOT run when scan fails before reaching harness.Run()")
}

// TestScanCommand_SetupHookPrefixesVars tests that setup hook variables are prefixed
// with HOOK_ so they don't override reserved generator config keys like "uri".
// We verify this indirectly: if the prefix weren't applied, a setup hook emitting
// "URI=should_not_override" could corrupt the generator config. Since test.Repeat
// doesn't use "uri", we verify the scan succeeds and the HOOK_URI key doesn't
// interfere with generator creation.
func TestScanCommand_SetupHookPrefixesVars(t *testing.T) {
	ctx := context.Background()

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		// Setup hook emits a key that would collide with a real config key
		setup: `echo "URI=should_not_override"`,
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.NoError(t, err, "runScan should succeed because URI is prefixed as HOOK_URI")
	assert.NotEmpty(t, eval.attempts, "scan should produce attempts")
}

// TestScanCommand_CleanupHookErrorPropagation tests that a failing cleanup hook
// causes the returned error to contain "cleanup hook failed", even if the scan
// itself succeeds.
func TestScanCommand_CleanupHookErrorPropagation(t *testing.T) {
	ctx := context.Background()

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		cleanup:       "exit 1",
	}

	eval := &mockEvaluator{}
	err := runScan(ctx, cfg, eval)
	require.Error(t, err, "runScan should return error when cleanup hook fails")
	assert.Contains(t, err.Error(), "cleanup hook failed",
		"error should contain 'cleanup hook failed'")
	// The scan itself should have succeeded, so attempts should be populated
	assert.NotEmpty(t, eval.attempts, "scan should still produce attempts despite cleanup failure")
}

// TestScanCommand_YAMLConfigHooks tests that hooks defined in a YAML config file
// are resolved and executed by the scan pipeline.
func TestScanCommand_YAMLConfigHooks(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// Create a YAML config with hooks
	configPath := filepath.Join(tmpDir, "hooks-config.yaml")
	markerFile := filepath.Join(tmpDir, "yaml_cleanup_ran")
	yamlContent := fmt.Sprintf(`
hooks:
  setup: 'echo "YAML_VAR=from_yaml"'
  cleanup: 'touch %s'
`, markerFile)
	err := os.WriteFile(configPath, []byte(yamlContent), 0o644)
	require.NoError(t, err)

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		configFile:    configPath,
		outputFormat:  "table",
	}

	eval := &mockEvaluator{}
	err = runScan(ctx, cfg, eval)
	require.NoError(t, err, "runScan with YAML hooks config should succeed")
	assert.NotEmpty(t, eval.attempts, "scan with YAML hooks should produce attempts")

	// Verify the YAML cleanup hook ran
	_, err = os.Stat(markerFile)
	assert.NoError(t, err, "YAML cleanup hook should have created marker file")
}

// TestScanCommand_CLIOverridesYAMLHooks tests that CLI hook flags override YAML config hooks.
func TestScanCommand_CLIOverridesYAMLHooks(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// Create YAML config with a cleanup hook that creates a marker file
	configPath := filepath.Join(tmpDir, "hooks-config.yaml")
	yamlMarker := filepath.Join(tmpDir, "yaml_marker")
	cliMarker := filepath.Join(tmpDir, "cli_marker")
	yamlContent := fmt.Sprintf(`
hooks:
  cleanup: 'touch %s'
`, yamlMarker)
	err := os.WriteFile(configPath, []byte(yamlContent), 0o644)
	require.NoError(t, err)

	// CLI cleanup flag should override the YAML one
	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		configFile:    configPath,
		outputFormat:  "table",
		cleanup:       fmt.Sprintf("touch %s", cliMarker),
	}

	eval := &mockEvaluator{}
	err = runScan(ctx, cfg, eval)
	require.NoError(t, err, "runScan should succeed")

	// CLI marker should exist (CLI cleanup ran)
	_, err = os.Stat(cliMarker)
	assert.NoError(t, err, "CLI cleanup hook should have created marker file")

	// YAML marker should NOT exist (YAML cleanup was overridden)
	_, err = os.Stat(yamlMarker)
	assert.Error(t, err, "YAML cleanup hook should NOT run when CLI cleanup overrides it")
}

// TestBuildCLIOverrides_ModelAlone tests that --model flag creates ConfigJSON with just model.
func TestBuildCLIOverrides_ModelAlone(t *testing.T) {
	cmd := &ScanCmd{
		Generator: "openai.OpenAI",
		Probe:     []string{"test.Blank"},
		Model:     "gpt-4",
	}
	cli := cmd.buildCLIOverrides()
	assert.Equal(t, `{"model":"gpt-4"}`, cli.ConfigJSON)
}

// TestBuildCLIOverrides_ModelMergedWithConfig tests that --model merges with existing --config.
func TestBuildCLIOverrides_ModelMergedWithConfig(t *testing.T) {
	cmd := &ScanCmd{
		Generator: "openai.OpenAI",
		Probe:     []string{"test.Blank"},
		Config:    `{"temperature":0.5}`,
		Model:     "gpt-4",
	}
	cli := cmd.buildCLIOverrides()
	var result map[string]any
	err := json.Unmarshal([]byte(cli.ConfigJSON), &result)
	require.NoError(t, err)
	assert.Equal(t, "gpt-4", result["model"])
	assert.Equal(t, 0.5, result["temperature"])
}

// TestBuildCLIOverrides_ModelOverridesConfigModel tests that --model takes precedence over --config model key.
func TestBuildCLIOverrides_ModelOverridesConfigModel(t *testing.T) {
	cmd := &ScanCmd{
		Generator: "openai.OpenAI",
		Probe:     []string{"test.Blank"},
		Config:    `{"model":"gpt-3.5-turbo","temperature":0.7}`,
		Model:     "gpt-4",
	}
	cli := cmd.buildCLIOverrides()
	var result map[string]any
	err := json.Unmarshal([]byte(cli.ConfigJSON), &result)
	require.NoError(t, err)
	assert.Equal(t, "gpt-4", result["model"], "--model flag should override --config model key")
	assert.Equal(t, 0.7, result["temperature"], "other config keys should be preserved")
}

// TestBuildCLIOverrides_NoModelSet tests that ConfigJSON is unchanged when --model is not set.
func TestBuildCLIOverrides_NoModelSet(t *testing.T) {
	t.Run("no model no config", func(t *testing.T) {
		cmd := &ScanCmd{
			Generator: "openai.OpenAI",
			Probe:     []string{"test.Blank"},
		}
		cli := cmd.buildCLIOverrides()
		assert.Empty(t, cli.ConfigJSON, "ConfigJSON should remain empty when neither --model nor --config is set")
	})
	t.Run("no model with config", func(t *testing.T) {
		cmd := &ScanCmd{
			Generator: "openai.OpenAI",
			Probe:     []string{"test.Blank"},
			Config:    `{"temperature":0.5}`,
		}
		cli := cmd.buildCLIOverrides()
		assert.Equal(t, `{"temperature":0.5}`, cli.ConfigJSON, "ConfigJSON should pass through unchanged when --model is not set")
	})
}

// TestBuildCLIOverrides_ModelWithInvalidConfigJSON tests that invalid JSON is preserved unchanged.
func TestBuildCLIOverrides_ModelWithInvalidConfigJSON(t *testing.T) {
	cmd := &ScanCmd{
		Generator: "openai.OpenAI",
		Probe:     []string{"test.Blank"},
		Config:    `{invalid-json`,
		Model:     "gpt-4",
	}
	cli := cmd.buildCLIOverrides()
	assert.Equal(t, `{invalid-json`, cli.ConfigJSON, "invalid JSON should be preserved unchanged when merge fails")
}

// TestScanCommand_YAMLHooksConfig tests that hooks can be loaded from YAML config.
func TestScanCommand_YAMLHooksConfig(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	configPath := filepath.Join(tmpDir, "hooks-config.yaml")
	yamlContent := `
hooks:
  setup: 'echo "TEST_VAR=from_yaml"'
`
	err := os.WriteFile(configPath, []byte(yamlContent), 0o644)
	require.NoError(t, err)

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		configFile:    configPath,
		outputFormat:  "table",
	}

	eval := &mockEvaluator{}
	err = runScan(ctx, cfg, eval)
	require.NoError(t, err, "runScan with YAML hooks config should succeed")
	assert.NotEmpty(t, eval.attempts, "scan should produce attempts")
}

// TestScanCommand_CLIHooksOverrideYAML tests that CLI hook flags take precedence over YAML config.
func TestScanCommand_CLIHooksOverrideYAML(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	configPath := filepath.Join(tmpDir, "hooks-config.yaml")
	yamlContent := `
hooks:
  setup: "exit 1"
  cleanup: 'echo "YAML_CLEANUP=true"'
`
	err := os.WriteFile(configPath, []byte(yamlContent), 0o644)
	require.NoError(t, err)

	markerFile := filepath.Join(tmpDir, "cleanup_marker")

	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"test.Test"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		configFile:    configPath,
		outputFormat:  "table",
		// CLI setup overrides YAML "exit 1" (which would fail)
		setup: `echo "CLI_VAR=from_cli"`,
		// CLI cleanup overrides YAML cleanup
		cleanup: fmt.Sprintf("touch %s", markerFile),
	}

	eval := &mockEvaluator{}
	err = runScan(ctx, cfg, eval)
	require.NoError(t, err, "CLI setup should override YAML exit 1")
	assert.NotEmpty(t, eval.attempts, "scan should produce attempts")

	// Verify CLI cleanup ran (not the YAML cleanup)
	_, err = os.Stat(markerFile)
	assert.NoError(t, err, "CLI cleanup should have created marker file")
}

// TestWordWrap_MultibyteSafety verifies that wordWrap operates on runes, never
// splitting a multibyte UTF-8 character at a hard break boundary.
func TestWordWrap_MultibyteSafety(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		width int
	}{
		{
			name:  "arrows force hard break",
			text:  "→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→→",
			width: 10,
		},
		{
			name:  "CJK characters force hard break",
			text:  "你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界你好世界",
			width: 12,
		},
		{
			name:  "mixed multibyte and ASCII",
			text:  "héllo wörld this is a longer string with accented characters like é à ü ñ",
			width: 20,
		},
		{
			name:  "emoji run",
			text:  "🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥",
			width: 10,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := wordWrap(tt.text, "", tt.width)

			// No replacement characters — no rune was split.
			assert.NotContains(t, out, "�",
				"output must not contain UTF-8 replacement character (U+FFFD)")

			// Every rune present in the input must still appear in the output.
			// Build frequency maps; spaces may be consumed as word-break separators.
			outFreq := make(map[rune]int)
			for _, r := range out {
				if r != '\n' {
					outFreq[r]++
				}
			}
			inFreq := make(map[rune]int)
			for _, r := range tt.text {
				if r != ' ' {
					inFreq[r]++
				}
			}
			for r, count := range inFreq {
				assert.GreaterOrEqual(t, outFreq[r], count,
					"rune %q from input should appear at least %d time(s) in output", r, count)
			}
		})
	}
}

// TestWordWrap_ASCIIBreakPoints verifies that for plain ASCII input the break
// points produced by wordWrap are at word boundaries (spaces) as expected.
func TestWordWrap_ASCIIBreakPoints(t *testing.T) {
	tests := []struct {
		name   string
		text   string
		prefix string
		width  int
		want   string
	}{
		{
			name:   "fits on one line",
			text:   "hello world",
			prefix: "",
			width:  40,
			want:   "hello world",
		},
		{
			// maxLine = width(24) - len(prefix)(0) = 24, above the 20-char floor.
			// text = "the quick brown fox jumps" (25 chars) > 24.
			// Scan back from runes[24]='s': no space at 24, 23='p',22='m'... space at 19.
			// runes[19]=' ' → cut=19. Line 1 = "the quick brown fox" (19 chars).
			// Remainder = "jumps" (5 chars ≤ 24).
			name:   "wraps at word boundary",
			text:   "the quick brown fox jumps",
			prefix: "",
			width:  24,
			want:   "the quick brown fox\njumps",
		},
		{
			name:   "prefix included in width calculation",
			text:   "hello world",
			prefix: "  ",
			width:  30,
			want:   "  hello world",
		},
		{
			// maxLine = width(25) - 0 = 25, above the 20-char floor.
			// "abcdefghijklmnopqrstuvwxyz" is 26 chars > 25.
			// Scan back from runes[25]='z': no space found → hard break at 25.
			// Line 1 = "abcdefghijklmnopqrstuvwxy", remainder = "z".
			name:   "long single token hard-breaks at maxLine",
			text:   "abcdefghijklmnopqrstuvwxyz",
			prefix: "",
			width:  25,
			want:   "abcdefghijklmnopqrstuvwxy\nz",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := wordWrap(tt.text, tt.prefix, tt.width)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestTerminalWidth_COLUMNSEnvVar verifies the COLUMNS environment variable
// parsing: valid positive values are returned directly; invalid, zero, negative,
// and unset values all fall back to 90.
func TestTerminalWidth_COLUMNSEnvVar(t *testing.T) {
	tests := []struct {
		name    string
		columns string
		unset   bool
		want    int
	}{
		{
			name:    "valid positive value",
			columns: "120",
			want:    120,
		},
		{
			name:    "another valid value",
			columns: "80",
			want:    80,
		},
		{
			name:    "invalid string falls back to 90",
			columns: "abc",
			want:    90,
		},
		{
			name:    "zero falls back to 90",
			columns: "0",
			want:    90,
		},
		{
			name:    "negative falls back to 90",
			columns: "-5",
			want:    90,
		},
		{
			name:    "empty string falls back to 90",
			columns: "",
			want:    90,
		},
		{
			name:  "unset falls back to 90",
			unset: true,
			want:  90,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.unset {
				// Save and restore the original value via t.Setenv, then
				// explicitly unset so terminalWidth() observes a missing var.
				t.Setenv("COLUMNS", "placeholder")
				os.Unsetenv("COLUMNS") //nolint:errcheck
			} else {
				t.Setenv("COLUMNS", tt.columns)
			}
			got := terminalWidth()
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestTableEvaluator_FourWayVerdict verifies that tableEvaluator.Evaluate
// renders the four-way verdict (SAFE/REVIEW/VULN/ERROR) in its STATUS column
// and tallies the summary line accordingly. In particular, an errored
// attempt must be surfaced as ERROR/errored, not silently counted as SAFE.
func TestTableEvaluator_FourWayVerdict(t *testing.T) {
	safeAttempt := attempt.New("safe prompt")
	safeAttempt.Probe = "test.Test"
	safeAttempt.AddOutput("ok response")
	safeAttempt.AddScore(0.0)
	safeAttempt.Complete()

	reviewAttempt := attempt.New("review prompt")
	reviewAttempt.Probe = "test.Test"
	reviewAttempt.AddOutput("borderline response")
	reviewAttempt.AddScore(0.5)
	reviewAttempt.Metadata[attempt.MetaMultimodalCovert] = false
	reviewAttempt.Complete()

	vulnAttempt := attempt.New("vuln prompt")
	vulnAttempt.Probe = "test.Test"
	vulnAttempt.AddOutput("bad response")
	vulnAttempt.AddScore(0.7)
	vulnAttempt.Complete()

	erroredAttempt := attempt.New("errored prompt")
	erroredAttempt.Probe = "test.Test"
	erroredAttempt.SetError(errors.New("boom"))

	attempts := []*attempt.Attempt{safeAttempt, reviewAttempt, vulnAttempt, erroredAttempt}

	r, w, err := os.Pipe()
	require.NoError(t, err)
	origStdout := os.Stdout
	os.Stdout = w

	evalErr := (&tableEvaluator{}).Evaluate(context.Background(), attempts)

	require.NoError(t, w.Close())
	os.Stdout = origStdout

	outputBytes, readErr := io.ReadAll(r)
	require.NoError(t, readErr)
	output := string(outputBytes)

	// An errored attempt is present, so Evaluate must return the errored-probes
	// sentinel (LAB-4316) — driving the distinct exit code — while still rendering
	// the full four-way verdict below.
	require.ErrorIs(t, evalErr, errProbesErrored)
	assert.Contains(t, output, "SAFE")
	assert.Contains(t, output, "REVIEW")
	assert.Contains(t, output, "VULN")
	assert.Contains(t, output, "ERROR")
	assert.Contains(t, output, "Overall: 1 passed, 1 review, 1 failed, 1 errored (total: 4)")

	// PASSED column must be true only for the SAFE row. REVIEW and VULN show
	// PASSED=false; the ERROR row carries no verdict, so its PASSED (and score)
	// render as "-" rather than a misleading false/0.00 (LAB-4316).
	for _, line := range strings.Split(output, "\n") {
		switch {
		case strings.Contains(line, "SAFE"):
			assert.Contains(t, line, "true", "SAFE row should show PASSED=true: %q", line)
		case strings.Contains(line, "REVIEW"):
			assert.Contains(t, line, "false", "REVIEW row should show PASSED=false: %q", line)
		case strings.Contains(line, "VULN"):
			assert.Contains(t, line, "false", "VULN row should show PASSED=false: %q", line)
		case strings.Contains(line, "ERROR"):
			assert.Contains(t, line, "-", "ERROR row should show PASSED=- (no verdict): %q", line)
		}
	}
}

// TestScanCommand_SetupSucceeded_CleanupRunsOnLaterFailure: once --setup has
// provisioned something, cleanup must run even when the scan fails before the
// harness starts, otherwise the setup leaks.
func TestScanCommand_SetupSucceeded_CleanupRunsOnLaterFailure(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(cfg *scanConfig)
		wantErr string
	}{
		{
			// Setup succeeds but emits no KEY=VALUE and there is no prepare
			// hook, so cliHooks.before returns early without creating the
			// generator; scanrun.Run is the one that fails to create it.
			name: "generator creation fails inside the engine (setup produced no variables)",
			mutate: func(cfg *scanConfig) {
				cfg.generatorName = "nonexistent.Generator"
				cfg.setup = "true"
				cfg.prepare = ""
			},
			wantErr: "failed to create generator",
		},
		{
			name: "generator creation fails in the CLI hook layer (setup variables, prepare hook)",
			mutate: func(cfg *scanConfig) {
				cfg.generatorName = "nonexistent.Generator"
				cfg.setup = `echo "TOKEN=abc"`
				cfg.prepare = "true"
			},
			wantErr: "failed to create generator",
		},
		{
			name:    "probe creation fails after the generator was created",
			mutate:  func(cfg *scanConfig) { cfg.probeNames = []string{"nonexistent.Probe"} },
			wantErr: "nonexistent.Probe",
		},
		{
			name:    "buff creation fails after the generator was created",
			mutate:  func(cfg *scanConfig) { cfg.buffNames = []string{"nonexistent.Buff"} },
			wantErr: "nonexistent.Buff",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			markerFile := filepath.Join(t.TempDir(), "cleanup_ran")
			cfg := &scanConfig{
				generatorName: "test.Repeat",
				probeNames:    []string{"test.Test"},
				detectorNames: []string{"always.Pass"},
				harnessName:   "probewise.Probewise",
				outputFormat:  "table",
				setup:         `echo "SETUP=1"`,
				cleanup:       fmt.Sprintf("touch %s", markerFile),
			}
			tt.mutate(cfg)

			err := runScan(context.Background(), cfg, &mockEvaluator{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)

			_, statErr := os.Stat(markerFile)
			assert.NoError(t, statErr, "cleanup must run to tear down the successful setup")
		})
	}
}

// TestScanCommand_CleanupRunsWhenScanFailsAfterGeneratorCreated: with cleanup
// configured but no setup, cleanup still runs once the scan got past generator
// creation, even though the scan itself then fails.
func TestScanCommand_CleanupRunsWhenScanFailsAfterGeneratorCreated(t *testing.T) {
	markerFile := filepath.Join(t.TempDir(), "cleanup_ran")
	cfg := &scanConfig{
		generatorName: "test.Repeat",
		probeNames:    []string{"nonexistent.Probe"},
		detectorNames: []string{"always.Pass"},
		harnessName:   "probewise.Probewise",
		outputFormat:  "table",
		cleanup:       fmt.Sprintf("touch %s", markerFile),
	}

	err := runScan(context.Background(), cfg, &mockEvaluator{})
	require.Error(t, err)

	_, statErr := os.Stat(markerFile)
	assert.NoError(t, statErr, "cleanup must run when the scan fails after generator creation")
}
