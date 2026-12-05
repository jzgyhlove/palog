//go:build unix

package store

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// diskUsagePct reports the used percentage of the filesystem containing path.
// Bavail (not Bfree) is used so reserved blocks count as "full", matching the
// moment writes actually start failing.
func diskUsagePct(path string) (float64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", path, err)
	}
	if st.Blocks == 0 {
		return 0, fmt.Errorf("statfs %s: zero blocks", path)
	}
	total := st.Blocks * uint64(st.Bsize)
	avail := st.Bavail * uint64(st.Bsize)
	if total <= avail {
		return 0, nil
	}
	return float64(total-avail) / float64(total) * 100, nil
}
