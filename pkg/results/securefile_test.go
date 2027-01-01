package results

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
)

func sampleReportAttempt() *attempt.Attempt {
	return &attempt.Attempt{
		Probe:     "test.Probe",
		Detector:  "always.Pass",
		Prompt:    "prompt",
		Outputs:   []string{"response"},
		Scores:    []float64{0.0},
		Timestamp: time.Now(),
		Status:    attempt.StatusComplete,
	}
}

func TestCreateReportFileOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes do not apply on Windows")
	}

	path := filepath.Join(t.TempDir(), "report.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
	require.NoError(t, os.Chmod(path, 0o644))

	f, err := createReportFile(path)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "report file mode = %o, want 600", info.Mode().Perm())
	assert.Zero(t, info.Size())
}

func TestCreateReportFileDevNull(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes do not apply on Windows")
	}

	t.Run("createReportFile", func(t *testing.T) {
		f, err := createReportFile(os.DevNull)
		require.NoError(t, err)
		require.NoError(t, f.Close())
	})

	t.Run("WriteJSONL", func(t *testing.T) {
		require.NoError(t, WriteJSONL(os.DevNull, []*attempt.Attempt{sampleReportAttempt()}))
	})
}

func TestReportWritersOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes do not apply on Windows")
	}

	sample := sampleReportAttempt()

	writers := []struct {
		name     string
		filename string
		write    func(path string) error
	}{
		{
			name:     "WriteHTML",
			filename: "report.html",
			write: func(path string) error {
				return WriteHTML(path, []*attempt.Attempt{sample})
			},
		},
		{
			name:     "WriteJSONL",
			filename: "report.jsonl",
			write: func(path string) error {
				return WriteJSONL(path, []*attempt.Attempt{sample})
			},
		},
		{
			name:     "NewStreamWriter",
			filename: "stream.jsonl",
			write: func(path string) error {
				sw, err := NewStreamWriter(path)
				if err != nil {
					return err
				}
				sw.Append(sample)
				return sw.Close()
			},
		},
	}

	cases := []struct {
		name        string
		preExisting bool
	}{
		{name: "new_file", preExisting: false},
		{name: "preexisting_0644", preExisting: true},
	}

	for _, w := range writers {
		for _, tc := range cases {
			t.Run(w.name+"/"+tc.name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), w.filename)
				if tc.preExisting {
					require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
					require.NoError(t, os.Chmod(path, 0o644))
				}

				require.NoError(t, w.write(path))

				info, err := os.Stat(path)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "report file mode = %o, want 600", info.Mode().Perm())
			})
		}
	}
}
