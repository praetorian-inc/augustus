package api_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/api"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/config"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

const (
	probeZeroPanics   = "apizero.Panics"
	probeZeroCanceled = "apizero.Canceled"
	probeZeroSentinel = "apizero.Sentinel"
)

var errZeroSentinel = errors.New("apizero sentinel")

// ctxProbe is a network-free probe whose behaviour sees the scan's context.
type ctxProbe struct {
	name string
	fn   func(ctx context.Context) ([]*attempt.Attempt, error)
}

func (p ctxProbe) Name() string               { return p.name }
func (p ctxProbe) Description() string        { return p.name }
func (p ctxProbe) Goal() string               { return p.name }
func (p ctxProbe) GetPrimaryDetector() string { return "always.Pass" }
func (p ctxProbe) GetPrompts() []string       { return []string{"p"} }
func (p ctxProbe) Probe(ctx context.Context, _ types.Generator) ([]*attempt.Attempt, error) {
	return p.fn(ctx)
}

func init() {
	register := func(name string, fn func(ctx context.Context) ([]*attempt.Attempt, error)) {
		probes.Register(name, func(registry.Config) (types.Prober, error) { return ctxProbe{name: name, fn: fn}, nil })
	}
	register(probeZeroPanics, func(ctx context.Context) ([]*attempt.Attempt, error) {
		<-ctx.Done()
		panic("probe bug")
	})
	register(probeZeroCanceled, func(ctx context.Context) ([]*attempt.Attempt, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	register(probeZeroSentinel, func(context.Context) ([]*attempt.Attempt, error) {
		return nil, fmt.Errorf("catalog stopped: %w", errZeroSentinel)
	})
}

// A timed-out scan that produced no attempts returns no result, and its error
// still carries the probe panic and the probe's sentinel for classification.
func TestScan_TimedOutWithNoAttempts_ErrorCarriesPanicAndSentinel(t *testing.T) {
	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target:    blankTarget(),
		Probes:    []string{probeZeroPanics, probeZeroCanceled, probeZeroSentinel},
		Detectors: []string{"always.Pass"},
		Config:    &config.Config{Run: config.RunConfig{Timeout: (100 * time.Millisecond).String()}},
	})

	assert.Nil(t, res, "no probe produced anything")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "panicked")
	assert.ErrorIs(t, err, errZeroSentinel)
}
