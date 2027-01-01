//go:build windows

package update

import (
	"os/exec"
	"syscall"
)

// detachProcess starts the installer in a new process group so it
// survives the app exiting (the update flow quits right after
// launching so the installer can replace the app's files). The
// installer window stays visible: no silent flags, no hidden window.
func detachProcess(cmd *exec.Cmd) {
	const (
		createNewProcessGroup = 0x00000200
		detachedProcess       = 0x00000008
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup | detachedProcess,
	}
}
