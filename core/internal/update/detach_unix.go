//go:build !windows

package update

import (
	"os/exec"
	"syscall"
)

// detachProcess puts the installer in its own session so it survives
// the app exiting (the update flow quits right after launching).
func detachProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
