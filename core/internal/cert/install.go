package cert

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func runTrustCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// thumbprint is the SHA-1 fingerprint used to delete exactly this CA from
// the trust store (deleting by common name could hit another CA with the
// same CN, or miss ours after a rename).
func (c *CA) thumbprint() (string, error) {
	if c == nil || c.cert == nil {
		return "", fmt.Errorf("CA 未加载，无法按指纹删除信任")
	}
	sum := sha1.Sum(c.cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

// InstallTrust installs the CA into the current user's trust store.
// Windows: certutil -user -addstore Root. macOS: security add-trusted-cert
// into the login keychain. The user should be told why before this runs.
func (c *CA) InstallTrust() error {
	if _, err := os.Stat(c.CertPath()); err != nil {
		return fmt.Errorf("CA 证书文件不存在: %w", err)
	}
	switch runtime.GOOS {
	case "windows":
		out, err := runTrustCmd("certutil", "-user", "-addstore", "Root", c.CertPath())
		if err != nil {
			return fmt.Errorf("certutil 安装证书失败: %v %s", err, out)
		}
		return nil
	case "darwin":
		out, err := runTrustCmd("security", "add-trusted-cert", "-r", "trustRoot",
			"-k", loginKeychain(), c.CertPath())
		if err != nil {
			return fmt.Errorf("security 安装证书失败: %v %s", err, out)
		}
		return nil
	default:
		return fmt.Errorf("当前系统请手动信任 %s", c.CertPath())
	}
}

// RemoveTrust removes exactly this CA (by SHA-1 thumbprint) from the user
// trust store.
func (c *CA) RemoveTrust() error {
	tp, err := c.thumbprint()
	if err != nil {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		out, err := runTrustCmd("certutil", "-user", "-delstore", "Root", tp)
		if err != nil {
			return fmt.Errorf("certutil 删除证书失败: %v %s", err, out)
		}
		return nil
	case "darwin":
		out, err := runTrustCmd("security", "delete-certificate", "-Z", tp, loginKeychain())
		if err != nil {
			return fmt.Errorf("security 删除证书失败: %v %s", err, out)
		}
		return nil
	default:
		return fmt.Errorf("当前系统请手动删除信任证书（指纹 %s）", tp)
	}
}

func loginKeychain() string {
	out, err := runTrustCmd("security", "default-keychain", "-d", "user")
	if err != nil {
		return "login.keychain-db"
	}
	s := string(out)
	start, end := -1, -1
	for i, ch := range s {
		if ch == '"' {
			if start < 0 {
				start = i + 1
			} else {
				end = i
				break
			}
		}
	}
	if start >= 0 && end > start {
		return s[start:end]
	}
	return "login.keychain-db"
}
