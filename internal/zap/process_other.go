//go:build !unix

package zap

import "os/exec"

func prepare(*exec.Cmd) {} // cancelling kills the Java process, ZAP's only one

func runTied(cmd *exec.Cmd, started chan<- error, exited chan<- struct{}) { run(cmd, started, exited) }
