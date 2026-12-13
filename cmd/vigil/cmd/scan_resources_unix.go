//go:build !windows

package cmd

import "syscall"

// lowerPriority sets this process's nice value.
func lowerPriority(level int) error {
	return syscall.Setpriority(syscall.PRIO_PROCESS, 0, level)
}
