//go:build linux

package agent

import (
	"testing"

	"github.com/NABIXcorp/auto-mon-collector/internal/lockfile"
)

// installLocked sees a real flock of the install lock through /proc/locks (the agent cannot open the file).
func TestInstallLockedSeesTheFlock(t *testing.T) {
	pre := t.TempDir()
	if installLocked(pre) {
		t.Fatal("no lock file, but locked")
	}
	l, err := lockfile.Acquire(pre)
	if err != nil {
		t.Fatal(err)
	}
	if !installLocked(pre) {
		t.Fatal("held lock not seen")
	}
	l.Release()
	if installLocked(pre) {
		t.Fatal("released lock still seen")
	}
}
