package results

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCreateReportFileOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes do not apply on Windows")
	}
	path := filepath.Join(t.TempDir(), "report.jsonl")
	// Pre-existing world-readable file must be tightened, not kept.
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := createReportFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("report file mode = %o, want 600", got)
	}
}
