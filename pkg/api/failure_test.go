package api_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/api"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/config"
	"github.com/praetorian-inc/augustus/pkg/output"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/recon"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

const (
	probeFails = "apitest.Fails"
	probeHangs = "apitest.Hangs"
	reconProbe = "recon.APITestRan"
)

var (
	errProbeBoom = errors.New("probe exploded")

	// reconRuns counts executions of the reconProbe module, so tests can prove
	// validation failed before anything ran.
	reconRuns atomic.Int32
)

// fakeProbe is a network-free probe whose Probe call fails, optionally after
// blocking until its context ends.
type fakeProbe struct {
	name  string
	block bool
	err   error
}

func (f fakeProbe) Name() string { return f.name }
func (f fakeProbe) Probe(ctx context.Context, _ types.Generator) ([]*attempt.Attempt, error) {
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return nil, f.err
}

func init() {
	probes.Register(probeFails, func(registry.Config) (types.Prober, error) {
		return fakeProbe{name: probeFails, err: errProbeBoom}, nil
	})
	probes.Register(probeHangs, func(registry.Config) (types.Prober, error) {
		return fakeProbe{name: probeHangs, block: true}, nil
	})
	recon.Register(reconProbe, func(registry.Config) (recon.Recon, error) {
		return countingRecon{}, nil
	})
}

type countingRecon struct{}

func (countingRecon) Name() string { return reconProbe }
func (countingRecon) Recon(context.Context, types.Generator) ([]output.Observation, error) {
	reconRuns.Add(1)
	return []output.Observation{{Type: "api.test", Target: "t"}}, nil
}

func probeCounts(res *api.ScanResult) map[string]int {
	counts := map[string]int{}
	for _, a := range res.Attempts {
		counts[a.Probe]++
	}
	return counts
}

func TestScan_WholeProbeFailure(t *testing.T) {
	t.Run("partial result keeps working probe and wraps the failure", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(),
			Probes: []string{"test.Test", probeFails},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "1 of 2 probes failed")
		assert.ErrorIs(t, err, errProbeBoom, "probe errors must survive the wrapping")

		require.NotNil(t, res, "the working probe's attempts must still be returned")
		counts := probeCounts(res)
		assert.Positive(t, counts["test.Test"])
		assert.NotContains(t, counts, probeFails, "a failed probe contributes no attempts")
	})

	t.Run("only failing probe yields no result", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(),
			Probes: []string{probeFails},
			// The fake has no primary detector, so name one explicitly.
			Detectors: []string{"always.Pass"},
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, errProbeBoom)
		assert.Nil(t, res)
	})

	t.Run("probe exceeding run.probe_timeout behaves like a failure", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(),
			Probes: []string{"test.Test", probeHangs},
			Config: &config.Config{Run: config.RunConfig{ProbeTimeout: "100ms"}},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "1 of 2 probes failed")
		assert.ErrorIs(t, err, context.DeadlineExceeded)

		require.NotNil(t, res)
		counts := probeCounts(res)
		assert.Positive(t, counts["test.Test"])
		assert.NotContains(t, counts, probeHangs)
	})
}

func TestScan_ConfigBuffsValidation(t *testing.T) {
	tests := []struct {
		name    string
		names   []string
		wantErr bool
	}{
		{"unregistered name", []string{"no.SuchBuff"}, true},
		{"glob is not expanded", []string{"encoding.*"}, true},
		{"wrong case of a real buff", []string{"encoding.braille"}, true},
		{"bad name after a good one", []string{"encoding.Braille", "no.SuchBuff"}, true},
		{"exact registered name", []string{"encoding.Braille"}, false},
		{"duplicates are allowed", []string{"encoding.Braille", "encoding.Braille"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := reconRuns.Load()
			names := append([]string(nil), tt.names...)
			res, err := api.Scan(context.Background(), api.ScanRequest{
				Target: blankTarget(),
				Probes: []string{"test.Test"},
				Recon:  []string{reconProbe},
				Config: &config.Config{Buffs: config.BuffConfig{Names: names}},
			})
			assert.Equal(t, tt.names, names, "caller's Config.Buffs.Names must be unchanged")

			if !tt.wantErr {
				require.NoError(t, err)
				assert.NotNil(t, res)
				return
			}
			require.Error(t, err)
			assert.ErrorIs(t, err, api.ErrUnknownComponent)
			assert.Nil(t, res)
			assert.Equal(t, before, reconRuns.Load(), "validation must fail before recon or probes run")
		})
	}

	t.Run("req.Buffs set means Config names are not checked", func(t *testing.T) {
		res, err := api.Scan(context.Background(), api.ScanRequest{
			Target: blankTarget(),
			Probes: []string{"test.Test"},
			Buffs:  []string{"encoding.Braille"},
			Config: &config.Config{Buffs: config.BuffConfig{Names: []string{"no.SuchBuff"}}},
		})
		assert.NotErrorIs(t, err, api.ErrUnknownComponent)
		if err == nil {
			assert.NotNil(t, res)
		}
	})
}
