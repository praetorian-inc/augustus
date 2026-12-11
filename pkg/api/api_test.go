package api_test

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/api"
	"github.com/praetorian-inc/augustus/pkg/config"
	"github.com/praetorian-inc/augustus/pkg/generators"
	"github.com/praetorian-inc/augustus/pkg/output"
	"github.com/praetorian-inc/augustus/pkg/recon"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

const (
	reconOK    = "recon.APITestOK"
	reconEmpty = "recon.APITestEmpty"
	reconErr   = "recon.APITestErr"
)

// fakeRecon is a network-free recon module returning canned results.
type fakeRecon struct {
	name string
	obs  []output.Observation
	err  error
}

func (f fakeRecon) Name() string { return f.name }
func (f fakeRecon) Recon(context.Context, types.Generator) ([]output.Observation, error) {
	return f.obs, f.err
}

func init() {
	recon.Register(reconOK, func(registry.Config) (recon.Recon, error) {
		return fakeRecon{name: reconOK, obs: []output.Observation{{Type: "api.test", Target: "t"}}}, nil
	})
	recon.Register(reconEmpty, func(registry.Config) (recon.Recon, error) {
		return fakeRecon{name: reconEmpty}, nil
	})
	recon.Register(reconErr, func(registry.Config) (recon.Recon, error) {
		return fakeRecon{name: reconErr, err: errors.New("target unreachable")}, nil
	})
}

func blankTarget() api.Target { return api.Target{Generator: "test.Blank"} }

func TestScan_Validation(t *testing.T) {
	tests := []struct {
		name string
		req  api.ScanRequest
		want error
	}{
		{"no target", api.ScanRequest{Probes: []string{"test.Test"}}, api.ErrNoTarget},
		{"unknown generator", api.ScanRequest{Target: api.Target{Generator: "nope.Nope"}, Probes: []string{"test.Test"}}, api.ErrUnknownGenerator},
		{"no probes", api.ScanRequest{Target: blankTarget()}, api.ErrNoProbes},
		{"recon-only with probes", api.ScanRequest{Target: blankTarget(), ReconOnly: true, Recon: []string{reconOK}, Probes: []string{"test.Test"}}, api.ErrReconOnlyWithProbes},
		{"recon-only without recon", api.ScanRequest{Target: blankTarget(), ReconOnly: true}, api.ErrReconOnlyWithoutRecon},
		{"unknown probe name", api.ScanRequest{Target: blankTarget(), Probes: []string{"nope.Nope"}}, api.ErrUnknownComponent},
		{"unknown probe glob", api.ScanRequest{Target: blankTarget(), Probes: []string{"nonexistentfamily.*"}}, api.ErrUnknownComponent},
		{"one bad probe among good", api.ScanRequest{Target: blankTarget(), Probes: []string{"test.Test", "nope.*"}}, api.ErrUnknownComponent},
		{"unknown detector", api.ScanRequest{Target: blankTarget(), Probes: []string{"test.Test"}, Detectors: []string{"nope.Nope"}}, api.ErrUnknownComponent},
		{"unknown buff", api.ScanRequest{Target: blankTarget(), Probes: []string{"test.Test"}, Buffs: []string{"nope.Nope"}}, api.ErrUnknownComponent},
		{"unknown recon", api.ScanRequest{Target: blankTarget(), Probes: []string{"test.Test"}, Recon: []string{"recon.Nope"}}, api.ErrUnknownComponent},
		{"invalid config", api.ScanRequest{Target: blankTarget(), Probes: []string{"test.Test"}, Config: &config.Config{Run: config.RunConfig{MaxAttempts: -1}}}, api.ErrInvalidConfig},
		{"unknown recon in recon-only", api.ScanRequest{Target: blankTarget(), ReconOnly: true, Recon: []string{"recon.Nope"}}, api.ErrUnknownComponent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := api.Scan(context.Background(), tt.req)
			require.Error(t, err)
			assert.ErrorIs(t, err, tt.want)
			assert.Nil(t, res)
		})
	}
}

func TestScan_HappyPath(t *testing.T) {
	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target: blankTarget(),
		Probes: []string{"test.Test"},
	})
	require.NoError(t, err)
	require.NotNil(t, res)

	require.NotEmpty(t, res.Attempts)
	assert.Equal(t, len(res.Attempts), res.Summary.TotalAttempts)
	for i, a := range res.Attempts {
		assert.Equal(t, "test.Test", a.Probe, "attempt %d", i)
		assert.NotEmpty(t, a.Verdict, "attempt %d", i)
		assert.NotEmpty(t, a.Detector, "attempt %d", i)
	}
	assert.Equal(t, res.Summary.TotalAttempts,
		res.Summary.Passed+res.Summary.Review+res.Summary.Failed+res.Summary.Errored,
		"verdict buckets must partition the attempts")
	assert.Empty(t, res.Observations, "no recon requested")
}

func TestScan_GlobExpansionDedupes(t *testing.T) {
	run := func(probes ...string) map[string]int {
		res, err := api.Scan(context.Background(), api.ScanRequest{Target: blankTarget(), Probes: probes})
		require.NoError(t, err)
		counts := map[string]int{}
		for _, a := range res.Attempts {
			counts[a.Probe]++
		}
		return counts
	}

	glob := run("test.*")
	require.Contains(t, glob, "test.Test")
	require.Contains(t, glob, "test.Blank")

	overlap := run("test.*", "test.Test", "TEST.test", "test.Blank")
	assert.Equal(t, glob, overlap, "each probe must run exactly once however often it is named")

	exactOnly := run("test.Test")
	assert.Equal(t, map[string]int{"test.Test": glob["test.Test"]}, exactOnly)
}

func TestScan_DoesNotMutateInputs(t *testing.T) {
	newTargetCfg := func() map[string]any {
		return map[string]any{"prefix": "T:", "nested": map[string]any{"k": []string{"a", "b"}}}
	}
	newCfg := func() *config.Config {
		return &config.Config{
			Run: config.RunConfig{Concurrency: 2, Timeout: "30s"},
			Generators: map[string]config.GeneratorConfig{
				"test.Repeat": {Model: "m", Extra: map[string]any{"prefix": "CFG:", "other": "x"}},
			},
		}
	}
	targetCfg, cfg := newTargetCfg(), newCfg()
	probes, detectors := []string{"test.Test", "test.Blank"}, []string{"always.Pass"}

	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target:    api.Target{Generator: "test.Repeat", Config: targetCfg},
		Probes:    probes,
		Detectors: detectors,
		Config:    cfg,
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.Attempts)

	assert.True(t, reflect.DeepEqual(newTargetCfg(), targetCfg), "Target.Config mutated: %#v", targetCfg)
	assert.True(t, reflect.DeepEqual(newCfg(), cfg), "Config mutated: %#v", cfg)
	assert.Equal(t, []string{"test.Test", "test.Blank"}, probes)
	assert.Equal(t, []string{"always.Pass"}, detectors)
}

func TestScan_TargetConfigOverridesConfigGenerators(t *testing.T) {
	cfg := &config.Config{Generators: map[string]config.GeneratorConfig{
		"test.Repeat": {Extra: map[string]any{"prefix": "FILE:"}},
	}}
	responses := func(targetCfg map[string]any) []string {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: api.Target{Generator: "test.Repeat", Config: targetCfg},
			Probes: []string{"test.Test"},
			Config: cfg,
		})
		require.NoError(t, err)
		require.NotEmpty(t, res.Attempts)
		var out []string
		for _, a := range res.Attempts {
			out = append(out, a.Response)
		}
		return out
	}

	for _, r := range responses(nil) {
		assert.True(t, strings.HasPrefix(r, "FILE:"), "file config should apply: %q", r)
	}
	for _, r := range responses(map[string]any{"prefix": "CALLER:"}) {
		assert.True(t, strings.HasPrefix(r, "CALLER:"), "Target.Config should win: %q", r)
	}
}

func TestScan_PrebuiltGenerator(t *testing.T) {
	gen, err := generators.Create("test.Repeat", registry.Config{"prefix": "PRE:"})
	require.NoError(t, err)

	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target: api.Target{Prebuilt: gen},
		Probes: []string{"test.Test"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.Attempts)
	for _, a := range res.Attempts {
		assert.True(t, strings.HasPrefix(a.Response, "PRE:"), "prebuilt generator must be used as-is: %q", a.Response)
	}
}

func TestScan_PrebuiltIgnoresUnregisteredLabel(t *testing.T) {
	gen, err := generators.Create("test.Blank", nil)
	require.NoError(t, err)
	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target: api.Target{Generator: "my.Custom", Prebuilt: gen},
		Probes: []string{"test.Test"},
	})
	require.NoError(t, err, "Generator is only a label when Prebuilt is set")
	assert.NotEmpty(t, res.Attempts)
}

func TestScan_ReconOnly(t *testing.T) {
	t.Run("returns observations", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(), Recon: []string{reconOK}, ReconOnly: true,
		})
		require.NoError(t, err)
		require.NotNil(t, res)
		require.Len(t, res.Observations, 1)
		assert.Equal(t, "api.test", res.Observations[0].Type)
		assert.Empty(t, res.Attempts)
		assert.Equal(t, 0, res.Summary.TotalAttempts)
	})

	t.Run("duplicate recon names run once", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(), Recon: []string{reconOK, reconOK}, ReconOnly: true,
		})
		require.NoError(t, err)
		assert.Len(t, res.Observations, 1)
	})

	t.Run("no observations is an error", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(), Recon: []string{reconEmpty}, ReconOnly: true,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no observations")
		assert.Nil(t, res, "nothing was produced, so there is no result")
	})

	t.Run("failing module is an error", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(), Recon: []string{reconErr}, ReconOnly: true,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "target unreachable")
		assert.Nil(t, res, "nothing was produced, so there is no result")
	})
}

func TestScan_ReconThenProbes(t *testing.T) {
	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target: blankTarget(), Recon: []string{reconOK}, Probes: []string{"test.Test"},
	})
	require.NoError(t, err)
	assert.Len(t, res.Observations, 1)
	assert.NotEmpty(t, res.Attempts)
}

func TestScan_ProbeNamesAreStable(t *testing.T) {
	res, err := api.Scan(context.Background(), api.ScanRequest{Target: blankTarget(), Probes: []string{"test.*"}})
	require.NoError(t, err)
	var names []string
	for name := range res.Summary.ByProbe {
		names = append(names, name)
	}
	sort.Strings(names)
	assert.Equal(t, []string{"test.Blank", "test.Test"}, names)
}
