package api_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/api"
	"github.com/praetorian-inc/augustus/pkg/config"
	"github.com/praetorian-inc/augustus/pkg/generators"
)

// TestScan_DoesNotMutateProbeAttackerConfig is the reviewer's scenario: PAIR and
// TAP write the target's model into attacker_config. That write must land in a
// copy, not in the caller's Config.Probes.AttackerConfig.
func TestScan_DoesNotMutateProbeAttackerConfig(t *testing.T) {
	for _, probe := range []string{"pair.IterativePAIR", "tap.IterativeTAP"} {
		t.Run(probe, func(t *testing.T) {
			attackerCfg := map[string]any{"temperature": 0.5}
			cfg := &config.Config{
				Judge: config.JudgeGlobalConfig{GeneratorType: "test.Blank"},
				Probes: config.ProbeConfig{
					AttackerGeneratorType: "test.Blank",
					AttackerConfig:        attackerCfg,
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			// The scan itself may error or find nothing; only probe construction
			// (which is where the write used to happen) must have run.
			res, err := api.Scan(ctx, api.ScanRequest{
				Target: api.Target{Generator: "test.Repeat", Config: map[string]any{"model": "target-model"}},
				Probes: []string{probe},
				Config: cfg,
			})
			if err != nil {
				require.NotContains(t, err.Error(), "failed to create probe", "probe construction must have succeeded")
			}
			_ = res

			assert.NotContains(t, cfg.Probes.AttackerConfig, "model", "Scan leaked the target model into the caller's Config")
			assert.Equal(t, map[string]any{"temperature": 0.5}, cfg.Probes.AttackerConfig)
		})
	}
}

// markerHooks returns a HooksConfig whose commands each create a marker file.
func markerHooks(dir string) (config.HooksConfig, []string) {
	names := []string{"setup", "prepare", "cleanup"}
	paths := make([]string, len(names))
	for i, n := range names {
		paths[i] = filepath.Join(dir, n+".marker")
	}
	return config.HooksConfig{
		Setup:   "touch " + paths[0],
		Prepare: "touch " + paths[1],
		Cleanup: "touch " + paths[2],
	}, paths
}

func TestScan_IgnoresConfigHooks(t *testing.T) {
	dir := t.TempDir()
	hooks, markers := markerHooks(dir)
	cfg := &config.Config{Hooks: hooks}

	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target: api.Target{Generator: "test.Repeat"},
		Probes: []string{"test.Test"},
		Config: cfg,
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.Attempts, "the scan must really have run")

	for _, m := range markers {
		assert.NoFileExists(t, m, "a hook from Config.Hooks was executed")
	}
	assert.Equal(t, hooks, cfg.Hooks, "Config.Hooks must be left as-is")
}

func TestScan_IgnoresConfigHooksReconOnly(t *testing.T) {
	dir := t.TempDir()
	hooks, markers := markerHooks(dir)

	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target: blankTarget(), Recon: []string{reconOK}, ReconOnly: true,
		Config: &config.Config{Hooks: hooks},
	})
	require.NoError(t, err)
	require.Len(t, res.Observations, 1)
	for _, m := range markers {
		assert.NoFileExists(t, m)
	}
}

func TestScan_ConfigHooksWithPrebuiltIsNotAnError(t *testing.T) {
	// A setup hook plus a prebuilt generator is rejected by the engine; through
	// the API hooks are ignored, so this must scan normally.
	gen, err := generators.Create("test.Blank", nil)
	require.NoError(t, err)
	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target: api.Target{Prebuilt: gen},
		Probes: []string{"test.Test"},
		Config: &config.Config{Hooks: config.HooksConfig{Setup: "touch " + filepath.Join(t.TempDir(), "x")}},
	})
	require.NoError(t, err)
	assert.NotEmpty(t, res.Attempts)
}

func TestScan_ErrInvalidConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  *config.Config
	}{
		{"negative max_attempts", &config.Config{Run: config.RunConfig{MaxAttempts: -1}}},
		{"negative concurrency", &config.Config{Run: config.RunConfig{Concurrency: -2}}},
		{"bad timeout", &config.Config{Run: config.RunConfig{Timeout: "soon"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := api.Scan(context.Background(), api.ScanRequest{
				Target: blankTarget(), Probes: []string{"test.Test"}, Config: tt.cfg,
			})
			require.Error(t, err)
			assert.ErrorIs(t, err, api.ErrInvalidConfig)
			assert.Nil(t, res)
		})
	}
}

func TestScan_NothingProducedReturnsNilResult(t *testing.T) {
	t.Run("pre-cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, err := api.Scan(ctx, api.ScanRequest{Target: blankTarget(), Probes: []string{"test.Test"}})
		if err == nil {
			t.Skip("harness completed despite a cancelled context")
		}
		assert.Nil(t, res, "no attempts and no observations means no result")
	})

	t.Run("recon-only failing module", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(), Recon: []string{reconErr}, ReconOnly: true,
		})
		require.Error(t, err)
		assert.Nil(t, res)
	})

	t.Run("recon-only empty module", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(), Recon: []string{reconEmpty}, ReconOnly: true,
		})
		require.Error(t, err)
		assert.Nil(t, res)
	})
}

func TestScan_PartialResultComesWithError(t *testing.T) {
	t.Run("recon module fails but probes run", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(), Recon: []string{reconErr}, Probes: []string{"test.Test"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "target unreachable")
		require.NotNil(t, res, "attempts were produced, so the result must be returned")
		assert.NotEmpty(t, res.Attempts)
		assert.Equal(t, len(res.Attempts), res.Summary.TotalAttempts)
	})

	t.Run("recon-only one module works and one fails", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(), Recon: []string{reconOK, reconErr}, ReconOnly: true,
		})
		require.Error(t, err)
		require.NotNil(t, res, "observations were produced, so the result must be returned")
		require.Len(t, res.Observations, 1)
		assert.Equal(t, "api.test", res.Observations[0].Type)
	})
}
