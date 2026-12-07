package scanrun

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/harnesses"
	"github.com/praetorian-inc/augustus/pkg/output"
	"github.com/praetorian-inc/augustus/pkg/recon"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/scanner"
	"github.com/praetorian-inc/augustus/pkg/types"
)

const onProbeDoneReconName = "recon.OnProbeDoneCounter"

// onProbeDoneReconRuns counts executions of the recon module, to prove nothing
// ran when Run rejects the options.
var onProbeDoneReconRuns atomic.Int32

type onProbeDoneRecon struct{}

func (onProbeDoneRecon) Name() string { return onProbeDoneReconName }
func (onProbeDoneRecon) Recon(context.Context, types.Generator) ([]output.Observation, error) {
	onProbeDoneReconRuns.Add(1)
	return []output.Observation{{Type: "t", Target: "t"}}, nil
}

func init() {
	recon.Register(onProbeDoneReconName, func(registry.Config) (recon.Recon, error) {
		return onProbeDoneRecon{}, nil
	})
}

// callCountingGenerator counts calls that would reach the target.
type callCountingGenerator struct{ calls atomic.Int32 }

func (g *callCountingGenerator) Generate(context.Context, *attempt.Conversation, int) ([]attempt.Message, error) {
	g.calls.Add(1)
	return []attempt.Message{{Role: attempt.RoleAssistant, Content: "r"}}, nil
}
func (g *callCountingGenerator) ClearHistory()       {}
func (g *callCountingGenerator) Name() string        { return "test.CallCounting" }
func (g *callCountingGenerator) Description() string { return "counts Generate calls" }

func TestRun_OnProbeDone_RejectedForNonProbewiseHarness(t *testing.T) {
	for _, harness := range []string{"agentwise.Agentwise", "batch.Batch"} {
		t.Run(harness, func(t *testing.T) {
			gen := &callCountingGenerator{}
			reconBefore := onProbeDoneReconRuns.Load()
			var onAttempt, onProbe, evaluated atomic.Int32

			outcome, err := Run(context.Background(), Options{
				Generator:   gen,
				Probes:      []string{"test.Test"},
				Recon:       []string{onProbeDoneReconName},
				Harness:     harness,
				OnAttempt:   func(*attempt.Attempt) { onAttempt.Add(1) },
				OnProbeDone: func(harnesses.ProbeResult) { onProbe.Add(1) },
				Evaluator:   countingEvaluator{&evaluated},
			})

			require.Error(t, err)
			assert.Contains(t, err.Error(), "OnProbeDone")
			assert.Contains(t, err.Error(), harness)
			assert.Nil(t, outcome, "rejected before recon starts")
			assert.Equal(t, reconBefore, onProbeDoneReconRuns.Load(), "recon must not run")
			assert.Zero(t, gen.calls.Load(), "the target must not be touched")
			assert.Zero(t, onAttempt.Load())
			assert.Zero(t, onProbe.Load())
			assert.Zero(t, evaluated.Load())
		})
	}
}

func TestRun_OnProbeDone_AcceptedForProbewise(t *testing.T) {
	for _, harness := range []string{"", DefaultHarness} {
		t.Run("harness="+harness, func(t *testing.T) {
			var results []harnesses.ProbeResult
			outcome, err := Run(context.Background(), Options{
				Generator:   &callCountingGenerator{},
				Probes:      []string{"test.Test"},
				Harness:     harness,
				ScannerOpts: scanner.DefaultOptions(), // zero Concurrency would block the scanner forever
				OnProbeDone: func(r harnesses.ProbeResult) { results = append(results, r) },
			})

			require.NoError(t, err)
			require.NotNil(t, outcome)
			require.Len(t, results, 1)
			assert.Equal(t, "test.Test", results[0].Probe)
			assert.NoError(t, results[0].Err)
			assert.NotEmpty(t, results[0].Attempts)
		})
	}
}

type countingEvaluator struct{ n *atomic.Int32 }

func (e countingEvaluator) Evaluate(context.Context, []*attempt.Attempt) error {
	e.n.Add(1)
	return nil
}
