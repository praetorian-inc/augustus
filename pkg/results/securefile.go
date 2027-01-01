package results

import (
	"os"
	"path/filepath"
)

func createReportFile(outputPath string) (*os.File, error) {
	outputPath = filepath.Clean(outputPath)
	file, err := os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- caller-chosen report output path
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if info.Mode().IsRegular() {
		if err := file.Chmod(0o600); err != nil {
			_ = file.Close()
			return nil, err
		}
	}
	return file, nil
}
