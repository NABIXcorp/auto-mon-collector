package agent

import (
	"fmt"
	"strings"
)

// flockHeld: /proc/locks has a FLOCK (not a waiter "->") on major:minor:inode. Line format:
// "1: FLOCK  ADVISORY  WRITE 1234 fd:00:131 0 EOF" (device numbers in hex, inode decimal).
func flockHeld(procLocks string, major, minor uint32, ino uint64) bool {
	want := fmt.Sprintf("%02x:%02x:%d", major, minor, ino)
	for _, ln := range strings.Split(procLocks, "\n") {
		f := strings.Fields(ln)
		if len(f) < 6 || f[1] != "FLOCK" {
			continue // "->" = a waiter, POSIX / OFDLCK = not ours
		}
		if f[5] == want {
			return true
		}
	}
	return false
}
