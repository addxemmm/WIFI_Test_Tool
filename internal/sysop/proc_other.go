//go:build !linux

package sysop

import "os/exec"

func configureProcess(_ *exec.Cmd) {}

// InterruptProcess force-kills the process on platforms without process groups.
func InterruptProcess(cmd *exec.Cmd) { KillProcess(cmd) }

// KillProcess force-kills the process.
func KillProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
