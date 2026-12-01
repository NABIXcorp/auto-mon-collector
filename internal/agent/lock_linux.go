//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/NABIXcorp/auto-mon-collector/internal/lockfile"
)

// procLocks is replaced in tests.
var procLocks = "/proc/locks"

// installLocked (v0.39.0): an apply / update / self-update holds <prefix>/.monitoring.lock. The agent cannot open
// the file (root 600), but it can stat it and read /proc/locks (world-readable): a FLOCK on that device + inode =
// held. Unreadable = not held (the root job check still applies).
func installLocked(prefix string) bool {
	fi, err := os.Stat(filepath.Join(prefix, lockfile.Name))
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	b, err := os.ReadFile(procLocks)
	if err != nil {
		return false
	}
	dev := uint64(st.Dev) //nolint:unconvert // not uint64 on every architecture
	major := uint32((dev>>8)&0xfff) | uint32((dev>>32)&^0xfff)
	minor := uint32(dev&0xff) | uint32((dev>>12)&^0xff)
	return flockHeld(string(b), major, minor, uint64(st.Ino)) //nolint:unconvert
}
