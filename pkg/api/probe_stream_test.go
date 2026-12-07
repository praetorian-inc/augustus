package api_test

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/api"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// The stream probes are registered once under fixed names; each test installs
// the behaviour of the ones it uses with setStreamBehavior.
var streamProbeNames = []string{"apistream.A", "apistream.B", "apistream.C"}

var streamBehaviors sync.Map // name -> func() ([]*attempt.Attempt, error)

type streamFake struct{ name string }

func (f streamFake) Name() string               { return f.name }
func (f streamFake) Description() string        { return f.name }
func (f streamFake) Goal() string               { return f.name }
func (f streamFake) GetPrimaryDetector() string { return "always.Pass" }
func (f streamFake) GetPrompts() []string       { return []string{"p"} }
func (f streamFake) Probe(context.Context, types.Generator) ([]*attempt.Attempt, error) {
	b, ok := streamBehaviors.Load(f.name)
	if !ok {
		return nil, fmt.Errorf("no behaviour installed for %s", f.name)
	}
	return b.(func() ([]*attempt.Attempt, error))()
}

func init() {
	for _, name := range streamProbeNames {
		probes.Register(name, func(registry.Config) (types.Prober, error) {
			return streamFake{name: name}, nil
		})
	}
}

func setStreamBehavior(t *testing.T, name string, fn func() ([]*attempt.Attempt, error)) {
	t.Helper()
	streamBehaviors.Store(name, fn)
	t.Cleanup(func() { streamBehaviors.Delete(name) })
}

func fakeAttempts(probe string, n int) []*attempt.Attempt {
	out := make([]*attempt.Attempt, 0, n)
	for i := 0; i < n; i++ {
		a := attempt.New("prompt")
		a.Probe = probe
		a.Detector = "always.Pass"
		a.AddOutput("response")
		out = append(out, a)
	}
	return out
}

// installOK makes probe return n attempts without error.
func installOK(t *testing.T, name string, n int) {
	t.Helper()
	setStreamBehavior(t, name, func() ([]*attempt.Attempt, error) { return fakeAttempts(name, n), nil })
}

func streamRequest(cb func(api.ProbeResult), names ...string) api.ScanRequest {
	return api.ScanRequest{
		Target:      blankTarget(),
		Probes:      names,
		Detectors:   []string{"always.Pass"},
		OnProbeDone: cb,
	}
}

func TestScan_OnProbeDone_Guarantees(t *testing.T) {
	wantCounts := map[string]int{"apistream.A": 1, "apistream.B": 2, "apistream.C": 3}
	for name, n := range wantCounts {
		installOK(t, name, n)
	}

	var (
		inFlight   atomic.Int32
		overlaps   atomic.Int32
		lastDone   atomic.Bool
		delivered  []api.ProbeResult // only touched from the callback goroutine, read after Scan
		perProbeCB = map[string]int{}
	)
	cb := func(pr api.ProbeResult) {
		if inFlight.Add(1) != 1 {
			overlaps.Add(1)
		}
		for i := 0; i < 50; i++ { // widen the window for a concurrent call to overlap
			runtime.Gosched()
		}
		delivered = append(delivered, pr)
		perProbeCB[pr.Probe]++
		if len(delivered) == len(wantCounts) {
			lastDone.Store(true)
		}
		inFlight.Add(-1)
	}

	res, err := api.Scan(context.Background(), streamRequest(cb, streamProbeNames...))
	require.NoError(t, err)
	require.NotNil(t, res)

	assert.True(t, lastDone.Load(), "every callback must have completed before Scan returns")
	assert.Zero(t, overlaps.Load(), "OnProbeDone must never run concurrently with itself")
	assert.Equal(t, map[string]int{"apistream.A": 1, "apistream.B": 1, "apistream.C": 1}, perProbeCB, "exactly once per probe")

	require.Len(t, res.Probes, len(delivered))
	total := 0
	for i, pr := range res.Probes {
		assert.Equal(t, delivered[i].Probe, pr.Probe, "ScanResult.Probes keeps delivery order (index %d)", i)
		assert.NoError(t, pr.Err)
		assert.Len(t, pr.Attempts, wantCounts[pr.Probe])
		assert.Len(t, delivered[i].Attempts, wantCounts[pr.Probe])
		for _, a := range pr.Attempts {
			assert.Equal(t, pr.Probe, a.Probe)
			assert.NotEmpty(t, a.Verdict, "attempts are scored before delivery")
			assert.Equal(t, "safe", a.Verdict)
		}
		total += len(pr.Attempts)
	}
	assert.Equal(t, len(res.Attempts), total, "ScanResult.Probes covers exactly the returned attempts")
}

func TestScan_Probes_PopulatedWithoutCallback(t *testing.T) {
	installOK(t, "apistream.A", 2)

	res, err := api.Scan(context.Background(), streamRequest(nil, "apistream.A"))
	require.NoError(t, err)
	require.Len(t, res.Probes, 1)
	assert.Equal(t, "apistream.A", res.Probes[0].Probe)
	assert.Len(t, res.Probes[0].Attempts, 2)
}

func TestScan_OnProbeDone_CallbackPanicIsRecovered(t *testing.T) {
	for name, n := range map[string]int{"apistream.A": 1, "apistream.B": 2, "apistream.C": 3} {
		installOK(t, name, n)
	}

	var calls atomic.Int32
	cb := func(pr api.ProbeResult) {
		if calls.Add(1) == 1 {
			panic("caller bug in " + pr.Probe)
		}
	}

	res, err := api.Scan(context.Background(), streamRequest(cb, streamProbeNames...))

	require.Error(t, err)
	assert.ErrorIs(t, err, api.ErrCallbackPanicked)
	assert.Contains(t, err.Error(), "caller bug")
	require.NotNil(t, res, "a callback panic must not discard the scan's results")
	assert.Equal(t, int32(3), calls.Load(), "the remaining probes must still be delivered")
	assert.Len(t, res.Probes, 3, "the probe whose callback panicked is still listed")
	assert.Len(t, res.Attempts, 1+2+3)
}

func TestScan_OnProbeDone_WholeProbeFailureDeliveredWithPartialAttempts(t *testing.T) {
	boom := errors.New("target fell over")
	installOK(t, "apistream.A", 1)
	setStreamBehavior(t, "apistream.B", func() ([]*attempt.Attempt, error) {
		return fakeAttempts("apistream.B", 2), boom
	})

	var mu sync.Mutex
	delivered := map[string]api.ProbeResult{}
	res, err := api.Scan(context.Background(), streamRequest(func(pr api.ProbeResult) {
		mu.Lock()
		defer mu.Unlock()
		delivered[pr.Probe] = pr
	}, "apistream.A", "apistream.B"))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 of 2 probes failed")
	assert.ErrorIs(t, err, boom)

	require.Len(t, delivered, 2)
	assert.NoError(t, delivered["apistream.A"].Err)
	failed := delivered["apistream.B"]
	require.Error(t, failed.Err)
	assert.ErrorIs(t, failed.Err, boom)
	require.Len(t, failed.Attempts, 2, "partial attempts of the failed probe are delivered")
	for _, a := range failed.Attempts {
		assert.Equal(t, "safe", a.Verdict, "partial attempts are scored")
	}

	require.NotNil(t, res)
	assert.Len(t, res.Attempts, 3, "partial attempts are part of the result")
	assert.Equal(t, 3, res.Summary.TotalAttempts)
	require.Len(t, res.Probes, 2)
	for _, pr := range res.Probes {
		if pr.Probe == "apistream.B" {
			assert.ErrorIs(t, pr.Err, boom)
		}
	}
}

func TestScan_OnProbeDone_FailedProbeWithNoAttemptsStillDelivered(t *testing.T) {
	boom := errors.New("nothing produced")
	setStreamBehavior(t, "apistream.A", func() ([]*attempt.Attempt, error) { return nil, boom })

	var got []api.ProbeResult
	res, err := api.Scan(context.Background(), streamRequest(func(pr api.ProbeResult) { got = append(got, pr) }, "apistream.A"))

	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
	assert.Nil(t, res, "no attempts and no observations: no result")
	require.Len(t, got, 1, "the failure is still reported through the callback")
	assert.ErrorIs(t, got[0].Err, boom)
	assert.Empty(t, got[0].Attempts)
}
