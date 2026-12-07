package probewise

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/harnesses"
	"github.com/praetorian-inc/augustus/pkg/probes"
)

// slowCtxDetector sleeps per attempt but returns as soon as its ctx is done.
// It cancels the scan context on its first call, so the scoring grace period
// starts while detection is still in progress.
type slowCtxDetector struct {
	cancelScan context.CancelFunc
	once       sync.Once
	calls      atomic.Int32
}

func (d *slowCtxDetector) Name() string        { return streamDetectorName }
func (d *slowCtxDetector) Description() string { return "slow, ctx-aware" }
func (d *slowCtxDetector) Detect(ctx context.Context, a *attempt.Attempt) ([]float64, error) {
	d.calls.Add(1)
	d.once.Do(d.cancelScan)
	select {
	case <-time.After(200 * time.Millisecond):
		return make([]float64, len(a.Outputs)), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Real path (no harness swapping): when the scan context ends while detection
// is slow, scoring is bounded by scoringGrace, every probe is still reported
// exactly once, cut-off probes say so, and the evaluator is skipped.
func TestProbewise_ScoringGrace_StopsScoringReportsEveryProbeAndSkipsEvaluator(t *testing.T) {
	old := scoringGrace
	scoringGrace = 50 * time.Millisecond
	t.Cleanup(func() { scoringGrace = old })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	det := &slowCtxDetector{cancelScan: cancel}
	eval := &streamEvaluator{}

	var mu sync.Mutex
	delivered := map[string][]harnesses.ProbeResult{}
	h := newStreamHarness(t, nil, nil, func(r harnesses.ProbeResult) {
		mu.Lock()
		delivered[r.Probe] = append(delivered[r.Probe], r)
		mu.Unlock()
	})

	probeList := []probes.Prober{okProbe("p1", 3), okProbe("p2", 3), okProbe("p3", 3)}

	start := time.Now()
	runErr := make(chan error, 1)
	go func() {
		runErr <- h.Run(ctx, streamGen(), probeList, []detectors.Detector{det}, eval)
	}()
	err := recv(t, runErr, "Run to return")
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "context canceled")
	assert.Nil(t, eval.attempts, "evaluator must not run when scoring was stopped")
	assert.Less(t, elapsed, 3*time.Second, "scoring must be bounded by the grace period, not the detector's 9 x 200ms")

	mu.Lock()
	defer mu.Unlock()
	for _, name := range []string{"p1", "p2", "p3"} {
		got := delivered[name]
		require.Len(t, got, 1, "probe %s must be delivered exactly once", name)
		require.Error(t, got[0].Err, "probe %s was cut off", name)
		assert.Contains(t, got[0].Err.Error(), "scoring stopped")
		assert.Len(t, got[0].Attempts, 3, "probe %s keeps its attempts", name)
	}
	assert.Less(t, int(det.calls.Load()), 9, "detection must stop before scoring every attempt")
}
