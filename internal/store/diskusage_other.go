//go:build !unix && !windows

package store

import "fmt"

// diskUsagePct is unsupported on this platform; the watchdog stays disabled.
func diskUsagePct(path string) (float64, error) {
	return 0, fmt.Errorf("disk usage check unsupported on this platform")
}
