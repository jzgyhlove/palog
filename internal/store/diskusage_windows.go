//go:build windows

package store

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// diskUsagePct reports the used percentage of the filesystem containing path.
// PALOG_MONGO_DATA_DIR is a directory; only strip to its parent when the path
// actually points at a file.
func diskUsagePct(path string) (float64, error) {
	dir := path
	if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
		dir = filepath.Dir(path)
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return 0, fmt.Errorf("GetDiskFreeSpaceEx %s: %w", path, err)
	}
	if total == 0 {
		return 0, fmt.Errorf("GetDiskFreeSpaceEx %s: zero total", path)
	}
	return float64(total-avail) / float64(total) * 100, nil
}
