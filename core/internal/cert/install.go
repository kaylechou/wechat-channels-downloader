package cert

import (
	"context"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// ErrTrustUnsupported means this OS has no automatic trust install/remove
// (InstallTrust never auto-installed there either). Callers may treat it
// as "nothing to remove" — unlike a real removal failure, which must stay
// visible and keep the CA files so the fingerprint is not lost.
var ErrTrustUnsupported = errors.New("当前系统不支持自动管理证书信任")

// runTrustCmd is a var so tests can capture the exact command instead of
// touching a real trust store.
var runTrustCmd = func(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// goos is a var so tests can exercise the Windows/macOS command lines on
// any host. It does not verify real trust-store behaviour.
var goos = runtime.GOOS

// ThumbprintSHA1 is the SHA-1 fingerprint used to delete exactly this CA
// from the trust store (deleting by common name could hit another CA with
// the same CN, or miss ours after a rename).
func ThumbprintSHA1(c *x509.Certificate) string {
	if c == nil {
		return ""
	}
	sum := sha1.Sum(c.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func (c *CA) thumbprint() (string, error) {
	if c != nil && c.cert != nil {
		return ThumbprintSHA1(c.cert), nil
	}
	// A CA that was never loaded (e.g. uninstall in a fresh process) can
	// still be identified from its on-disk certificate. Only a truly
	// zero CA (no cert, no dir) has no fingerprint to act on.
	if c != nil && c.dir != "" {
		return FingerprintOfCertFile(c.CertPath())
	}
	return "", fmt.Errorf("CA 未加载且无证书目录，无法确定指纹删除信任；请用 wcd ca uninstall（按磁盘 ca.crt 指纹删除）")
}

// FingerprintOfCertFile parses a PEM (or DER) certificate file and returns
// its SHA-1 thumbprint. A missing/unparseable file is an error: without
// the fingerprint we must not guess at a trust-store entry by name.
func FingerprintOfCertFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("读取 CA 证书文件失败，无法确定指纹: %w", err)
	}
	der := b
	if block, _ := pem.Decode(b); block != nil {
		if block.Type != "CERTIFICATE" {
			return "", fmt.Errorf("%s 不是 CERTIFICATE PEM", path)
		}
		der = block.Bytes
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return "", fmt.Errorf("解析 CA 证书文件 %s 失败，无法确定指纹: %w", path, err)
	}
	return ThumbprintSHA1(c), nil
}

// validThumbprint accepts exactly a 40-hex-char SHA-1 fingerprint.
func validThumbprint(tp string) bool {
	if len(tp) != 40 {
		return false
	}
	for _, ch := range tp {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F') {
			return false
		}
	}
	return true
}

// InstallTrust installs the CA into the current user's trust store.
// Windows: certutil -user -addstore Root. macOS: security add-trusted-cert
// into the login keychain. The user should be told why before this runs.
func (c *CA) InstallTrust() error {
	if c == nil || c.dir == "" {
		return fmt.Errorf("CA 未加载，无法安装信任")
	}
	if _, err := os.Stat(c.CertPath()); err != nil {
		return fmt.Errorf("CA 证书文件不存在: %w", err)
	}
	switch goos {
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
		return fmt.Errorf("%w：请手动信任 %s", ErrTrustUnsupported, c.CertPath())
	}
}

// RemoveTrust removes exactly this CA (by SHA-1 thumbprint) from the user
// trust store. It works for a loaded CA and for an unloaded CA whose dir
// still holds ca.crt; a zero CA is an error, never a silent no-op.
func (c *CA) RemoveTrust() error {
	tp, err := c.thumbprint()
	if err != nil {
		return err
	}
	return RemoveTrustByFingerprint(tp)
}

// RemoveTrustByCertFile removes the trust entry for the certificate in
// path, identified by its fingerprint. Call it BEFORE deleting the file:
// once ca.crt is gone the fingerprint is unrecoverable and only a risky
// by-name deletion would remain.
func RemoveTrustByCertFile(path string) error {
	tp, err := FingerprintOfCertFile(path)
	if err != nil {
		return err
	}
	return RemoveTrustByFingerprint(tp)
}

// RemoveTrustByFingerprint removes one trust-store entry by SHA-1
// thumbprint. Failure (including "not present" on Windows/macOS) is
// returned, not swallowed; callers that want idempotence should check
// presence first (detect.TrustPresentIn).
func RemoveTrustByFingerprint(tp string) error {
	tp = strings.ToUpper(strings.TrimSpace(tp))
	if !validThumbprint(tp) {
		return fmt.Errorf("证书指纹不合法（应为 40 位十六进制 SHA-1）: %q", tp)
	}
	switch goos {
	case "windows":
		out, err := runTrustCmd("certutil", "-user", "-delstore", "Root", tp)
		if err != nil {
			return fmt.Errorf("certutil 删除证书失败（指纹 %s）: %v %s", tp, err, out)
		}
		return nil
	case "darwin":
		out, err := runTrustCmd("security", "delete-certificate", "-Z", tp, loginKeychain())
		if err != nil {
			return fmt.Errorf("security 删除证书失败（指纹 %s）: %v %s", tp, err, out)
		}
		return nil
	default:
		return fmt.Errorf("%w：请手动删除信任证书（指纹 %s）", ErrTrustUnsupported, tp)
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
