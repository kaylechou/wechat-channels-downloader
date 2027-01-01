//go:build windows

package proxy

import (
	"fmt"
	"syscall"
)

// refreshWinINet notifies WinINet (and thus browsers/WeChat) that the
// Internet Settings proxy values changed, via InternetSetOption with
// INTERNET_OPTION_SETTINGS_CHANGED (39) followed by
// INTERNET_OPTION_REFRESH (37). Registry writes alone are not picked
// up by already-running applications.
func refreshWinINet() error {
	wininet := syscall.NewLazyDLL("wininet.dll")
	proc := wininet.NewProc("InternetSetOptionW")
	for _, option := range []uintptr{39, 37} {
		r1, _, errno := proc.Call(0, option, 0, 0)
		if r1 == 0 {
			return fmt.Errorf("InternetSetOption(%d): %v", option, errno)
		}
	}
	return nil
}
