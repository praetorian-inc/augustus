package scanner_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/scanner"
)

// A probe that panics while the overall scan is being cancelled is still
// counted: Failed, with the panic as its error (a cancelled probe is not
// counted, but a panic is a real failure). Its callback fires exactly once.
func TestScanner_Run_ProbePanicDuringCancel_CountedFailed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := make(chan struct{})
	ps := []scanner.Prober{
		newFnProbe("boom", func(ctx context.Context) ([]*attempt.Attempt, error) {
			close(started)
			<-ctx.Done()
			panic("kaboom after cancel")
		}),
	}

	var (
		mu       sync.Mutex
		progress []error
	)
	s := scanner.New(scanner.Options{Concurrency: 1})
	s.SetProgressCallback(func(_ string, _, _ int, _ time.Duration, err error) {
		mu.Lock()
		progress = append(progress, err)
		mu.Unlock()
	})
	rec := &outcomeRecorder{}
	s.SetProbeCompleteCallback(rec.record)

	go func() {
		<-started
		cancel()
	}()
	results := s.Run(ctx, ps, &mockGenerator{})

	require.ErrorIs(t, results.Error, context.Canceled, "the scan itself was cancelled")
	assert.Equal(t, 1, results.Failed, "a panic is counted even though the scan was cancelled")
	assert.Equal(t, 0, results.Succeeded)
	require.Len(t, results.Errors, 1)
	assert.Contains(t, results.Errors[0].Error(), "panicked")
	assert.Contains(t, results.Errors[0].Error(), "kaboom after cancel")

	got := rec.byProbe(t) // fails if delivered more than once
	require.Len(t, got, 1)
	require.Error(t, got["boom"].Err)
	assert.Contains(t, got["boom"].Err.Error(), "kaboom after cancel")
	assert.NotContains(t, got["boom"].Err.Error(), "canceled: context canceled", "reported as the panic, not as a plain cancellation")

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, progress, 1, "progress fires for a counted probe")
	require.Error(t, progress[0])
	assert.Contains(t, progress[0].Error(), "panicked")
}
