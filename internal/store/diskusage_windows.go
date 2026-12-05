//go:build windows

package store

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// diskUsagePct reports the used percentage of the filesystem containing path.
// GetDiskFreeSpaceExW requires a directory, so pass the parent.
func diskUsagePct(path string) (float64, error) {
	dir := filepath.Dir(path)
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
