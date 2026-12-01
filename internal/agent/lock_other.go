//go:build !linux

package agent

// installLocked: the agent runs on Linux only (see lock_linux.go).
func installLocked(string) bool { return false }
