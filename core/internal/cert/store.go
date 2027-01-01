package cert

// CertStore is the certificate-lifecycle domain interface (second
// review, §2.2): orchestration code depends on this contract instead of
// the concrete CA/trust-store functions, and every operation is keyed
// by the CA's SHA-1 fingerprint — never by common name, never by a
// zero-value CA. InstallTrust/RemoveTrust refuse a fingerprint that
// does not match this store's CA (when the CA file is present), so a
// stale fingerprint from another install cannot silently act on the
// wrong trust entry.

import (
	"fmt"
	"os"
	"strings"
)

// TrustProbe reports whether a fingerprint is present in the OS trust
// store. It is injected because the real probe lives in internal/detect
// (which imports this package, so cert cannot import it back);
// orchestration wires detect.TrustPresentIn-shaped probes in. known=false
// means "could not determine" and must never be read as "not trusted".
type TrustProbe func(fingerprint string) (present, known bool, detail string)

// Store is the CertStore contract.
type Store interface {
	// EnsureCA loads the CA, generating it only on first run.
	EnsureCA() (*CA, error)
	// Fingerprint returns the SHA-1 thumbprint identifying this CA,
	// from the loaded CA or the on-disk certificate.
	Fingerprint() (string, error)
	// InstallTrust installs trust for exactly this fingerprint.
	InstallTrust(fingerprint string) error
	// VerifyTrust probes the OS trust store for this fingerprint.
	VerifyTrust(fingerprint string) (present, known bool, detail string, err error)
	// RemoveTrust removes exactly this fingerprint from the trust store.
	RemoveTrust(fingerprint string) error
}

// DirStore is the filesystem-backed Store adapter over EnsureCA and the
// fingerprint-keyed trust functions in install.go.
type DirStore struct {
	Dir   string
	Probe TrustProbe // optional; nil = VerifyTrust reports known=false

	ca *CA
}

var _ Store = (*DirStore)(nil)

func (s *DirStore) EnsureCA() (*CA, error) {
	if s.ca != nil {
		return s.ca, nil
	}
	ca, err := EnsureCA(s.Dir)
	if err != nil {
		return nil, err
	}
	s.ca = ca
	return ca, nil
}

func (s *DirStore) Fingerprint() (string, error) {
	if s.ca != nil {
		return s.ca.thumbprint()
	}
	return (&CA{dir: s.Dir}).thumbprint()
}

// checkFingerprint validates fp's shape and, when this store's own
// fingerprint is determinable, that fp is that fingerprint. When the
// CA file is already gone (uninstall recovery: fingerprint recovered
// from the runtime-state snapshot) own is undeterminable and the
// well-formed fp is accepted as the only identifier left.
func (s *DirStore) checkFingerprint(fp string) (string, error) {
	fp = strings.ToUpper(strings.TrimSpace(fp))
	if !validThumbprint(fp) {
		return "", fmt.Errorf("证书指纹不合法（应为 40 位十六进制 SHA-1）: %q", fp)
	}
	if own, err := s.Fingerprint(); err == nil && own != fp {
		return "", fmt.Errorf("指纹 %s 与本机 CA 指纹 %s 不一致，拒绝操作（避免动到其它 CA 的信任条目）", fp, own)
	}
	return fp, nil
}

func (s *DirStore) InstallTrust(fingerprint string) error {
	if _, err := s.checkFingerprint(fingerprint); err != nil {
		return err
	}
	ca := s.ca
	if ca == nil {
		ca = &CA{dir: s.Dir}
	}
	return ca.InstallTrust()
}

func (s *DirStore) VerifyTrust(fingerprint string) (bool, bool, string, error) {
	fp, err := s.checkFingerprint(fingerprint)
	if err != nil {
		return false, false, "", err
	}
	if s.Probe == nil {
		return false, false, "未注入信任探针，无法确认系统信任状态", nil
	}
	present, known, detail := s.Probe(fp)
	return present, known, detail, nil
}

func (s *DirStore) RemoveTrust(fingerprint string) error {
	fp, err := s.checkFingerprint(fingerprint)
	if err != nil {
		return err
	}
	return RemoveTrustByFingerprint(fp)
}

// --- Windows private-key ACL plan (pure, testable on any OS) ---

// icaclsPlan returns the icacls invocations that restrict path's DACL
// to the current user plus SYSTEM, using only the standard library
// (exec of the inbox icacls.exe) instead of golang.org/x/sys/windows:
// the core's zero-external-dependency property is worth more here than
// the registry/ACL APIs x/sys would add, and icacls is present on every
// supported Windows. Sequence matters: /reset first drops any explicit
// ACEs for other accounts, /grant:r then adds explicit full control for
// user and SYSTEM, /inheritance:r finally removes inherited ACEs
// (other users/groups from the profile directory) while keeping the
// explicit grants. Arguments are passed as argv, never through a shell.
func icaclsPlan(path, user string) ([][]string, error) {
	if path == "" {
		return nil, fmt.Errorf("私钥路径为空")
	}
	if err := validWindowsAccount(user); err != nil {
		return nil, err
	}
	return [][]string{
		{"icacls", path, "/reset"},
		{"icacls", path, "/grant:r", user + ":(F)"},
		{"icacls", path, "/grant:r", "SYSTEM:(F)"},
		{"icacls", path, "/inheritance:r"},
	}, nil
}

// validWindowsAccount accepts DOMAIN\user or plain user account names
// as returned by os/user.Current().Username, rejecting anything that
// could be misread as an icacls switch or SID expression.
func validWindowsAccount(user string) error {
	if user == "" || len(user) > 256 {
		return fmt.Errorf("Windows 账户名不合法: %q", user)
	}
	if strings.HasPrefix(user, "-") || strings.HasPrefix(user, "/") || strings.HasPrefix(user, "*") {
		return fmt.Errorf("Windows 账户名不合法: %q", user)
	}
	for _, ch := range user {
		if ch < 0x20 || ch == 0x7f || strings.ContainsRune(`"()<>|?*:`, ch) {
			// ':' would let a crafted name smuggle a second grant
			// target ("evil:(F)" style) into the /grant argument.
			return fmt.Errorf("Windows 账户名含非法字符: %q", user)
		}
	}
	if strings.Count(user, `\`) > 1 {
		return fmt.Errorf("Windows 账户名不合法: %q", user)
	}
	return nil
}

// hardenKeyFileMode is the non-Windows half of key hardening, kept as a
// plain function so the mode contract is testable everywhere.
func hardenKeyFileMode(path string) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("收紧私钥权限失败: %w", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("私钥权限仍过宽: %o", fi.Mode().Perm())
	}
	return nil
}
