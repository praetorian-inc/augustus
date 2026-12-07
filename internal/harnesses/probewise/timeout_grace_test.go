package probewise

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/results"
	"github.com/praetorian-inc/augustus/pkg/scanner"
)

// releaseSignalDetector blocks until its scoring context ends, then reports
// when that happened.
type releaseSignalDetector struct {
	released chan time.Time
}

func (d *releaseSignalDetector) Name() string        { return streamDetectorName }
func (d *releaseSignalDetector) Description() string { return "blocks until its context ends" }
func (d *releaseSignalDetector) Detect(ctx context.Context, _ *attempt.Attempt) ([]float64, error) {
	<-ctx.Done()
	d.released <- time.Now()
	return nil, ctx.Err()
}

// The scoring grace countdown starts when run.timeout fires, not when the last
// probe returns: a probe that ignores cancellation for a long time must not
// keep an already-scored-in-flight detector alive past timeout + scoringGrace.
func TestProbewise_ScoringGrace_StartsAtRunTimeoutNotAfterSlowProbeReturns(t *testing.T) {
	const timeout, grace = 100 * time.Millisecond, 100 * time.Millisecond
	shortGrace(t, grace)

	opts := scanner.DefaultOptions()
	opts.Timeout = timeout

	// The slow probe ignores its context until the test releases it.
	release := make(chan struct{})
	slow := &streamProbe{name: "slow", fn: func(context.Context) ([]*attempt.Attempt, error) {
		<-release
		return nil, nil
	}}
	det := &releaseSignalDetector{released: make(chan time.Time, 1)}
	eval := &streamEvaluator{}
	h := newStreamHarness(t, &opts, nil, nil)

	start := time.Now()
	runErr := runInBackground(h, context.Background(), []probes.Prober{completedProbe("fast", 1), slow}, []detectors.Detector{det}, eval)

	var releasedAt time.Time
	select {
	case releasedAt = <-det.released:
	case <-time.After(2 * time.Second):
		close(release)
		<-runErr
		require.FailNow(t, "the detector was not released while the slow probe was still running")
	}
	assert.Less(t, releasedAt.Sub(start), time.Second, "the detector must be released about timeout+grace after start")

	select {
	case err := <-runErr:
		require.FailNow(t, "Run returned before the slow probe did", "err=%v", err)
	default:
	}

	close(release)
	err := recv(t, runErr, "Run to return after the slow probe")

	require.Error(t, err)
	require.Len(t, eval.attempts, 1)
	assert.Equal(t, "fast-0", eval.attempts[0].ID)
	assert.Equal(t, "error", results.Verdict(eval.attempts[0]), "a cut-off attempt must never read as safe")
	assert.NotEqual(t, "safe", results.Verdict(eval.attempts[0]))
}

var errNoResultsSentinel = errors.New("probe sentinel")

// When the scan is timed out and produced no attempts, the "no results" error
// still carries every probe's error: a panic and a classifiable sentinel.
func TestProbewise_NoResults_ErrorCarriesProbePanicAndSentinel(t *testing.T) {
	shortGrace(t, 50*time.Millisecond)

	opts := scanner.DefaultOptions()
	opts.Timeout = 100 * time.Millisecond

	panicking := &streamProbe{name: "panicker", fn: func(ctx context.Context) ([]*attempt.Attempt, error) {
		<-ctx.Done()
		panic("probe bug")
	}}
	cancelled := &streamProbe{name: "cancelled", fn: func(ctx context.Context) ([]*attempt.Attempt, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	failing := &streamProbe{name: "failing", fn: func(context.Context) ([]*attempt.Attempt, error) {
		return nil, fmt.Errorf("enumeration stopped: %w", errNoResultsSentinel)
	}}
	eval := &streamEvaluator{}
	h := newStreamHarness(t, &opts, nil, nil)

	err := recv(t, runInBackground(h, context.Background(), []probes.Prober{panicking, cancelled, failing}, []detectors.Detector{&streamDetector{}}, eval), "Run to return")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "scan failed with no results")
	assert.Contains(t, err.Error(), "panicked")
	assert.ErrorIs(t, err, errNoResultsSentinel)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Nil(t, eval.attempts, "nothing to evaluate")
}
