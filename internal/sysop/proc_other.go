//go:build !linux

package sysop

import (
	"os"
	"os/exec"
	"time"
)

func configureProcess(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = 3 * time.Second
}

// InterruptProcess force-kills the process on platforms without process groups.
func InterruptProcess(cmd *exec.Cmd) { KillProcess(cmd) }

// KillProcess force-kills the process.
func KillProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
