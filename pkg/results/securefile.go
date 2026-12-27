package results

import "os"

// createReportFile creates or truncates a scan report file with
// owner-only permissions. Reports contain the exact prompts sent to a
// target and the responses received, which can include credentials or
// personal data a model leaked; they must not be world-readable by
// default on shared machines. An existing file is tightened too,
// because os.OpenFile only applies the mode at creation time.
func createReportFile(outputPath string) (*os.File, error) {
	file, err := os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
