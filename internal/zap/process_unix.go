//go:build unix && !linux

package zap

import (
	"os/exec"
	"syscall"
)

// prepare puts ZAP in its own process group, so that a kill reaches all of it.
func prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

func runTied(cmd *exec.Cmd, started chan<- error, exited chan<- struct{}) { run(cmd, started, exited) }
