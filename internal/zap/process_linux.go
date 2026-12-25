package zap

import (
	"os/exec"
	"runtime"
	"syscall"
)

// prepare puts ZAP in its own process group, so that Ctrl-C reaches vigil only
// and a kill reaches all of ZAP. The kernel kills ZAP if vigil itself dies.
func prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// runTied runs cmd to its end. Pdeathsig fires when the starting thread ends,
// so that thread has to stay.
func runTied(cmd *exec.Cmd, started chan<- error, exited chan<- struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	run(cmd, started, exited)
}
