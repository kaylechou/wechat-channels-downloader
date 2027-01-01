//go:build windows

package cert

import (
	"context"
	"fmt"
	"os/exec"
	"os/user"
	"time"
)

// runACLcmd is a var so Windows tests can capture the exact icacls
// invocations instead of mutating a real ACL.
var runACLcmd = func(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// hardenKeyFile restricts the CA private key's DACL to the current
// user plus SYSTEM via inbox icacls.exe (standard library only; see
// icaclsPlan for the sequence and the x/sys trade-off). Go file-mode
// bits do not set a Windows ACL, so without this the key relies solely
// on the profile-directory ACL. Failure is returned, never swallowed:
// EnsureCA fails closed rather than leaving a broadly readable key.
// NOTE: compile-verified for windows/amd64+arm64; not yet exercised on
// a real Windows machine — first real-machine run must confirm the
// resulting ACL (icacls ca.key) before this is claimed verified.
func hardenKeyFile(path string) error {
	u, err := user.Current()
	if err != nil {
		return fmt.Errorf("无法确定当前 Windows 用户，拒绝留下未收紧 ACL 的私钥: %w", err)
	}
	plan, err := icaclsPlan(path, u.Username)
	if err != nil {
		return err
	}
	for _, argv := range plan {
		out, err := runACLcmd(argv[0], argv[1:]...)
		if err != nil {
			return fmt.Errorf("icacls 收紧私钥 ACL 失败（%v）: %v %s", argv[2:], err, out)
		}
	}
	return nil
}
