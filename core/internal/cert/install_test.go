package cert

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeTrustCmd captures trust-store commands; no real store is touched.
func fakeTrustCmd(t *testing.T, fakeOS string) *[][]string {
	t.Helper()
	oldCmd, oldOS := runTrustCmd, goos
	var calls [][]string
	runTrustCmd = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		if name == "security" && len(args) > 0 && args[0] == "default-keychain" {
			return []byte("\"/Users/x/Library/Keychains/login.keychain-db\"\n"), nil
		}
		return []byte("ok"), nil
	}
	goos = fakeOS
	t.Cleanup(func() { runTrustCmd, goos = oldCmd, oldOS })
	return &calls
}

func TestZeroCARemoveTrustFailsVisibly(t *testing.T) {
	if err := (&CA{}).RemoveTrust(); err == nil {
		t.Fatal("zero CA RemoveTrust must error, not silently succeed")
	}
	var nilCA *CA
	if err := nilCA.RemoveTrust(); err == nil {
		t.Fatal("nil CA RemoveTrust must error")
	}
	// Unloaded CA with a dir but no ca.crt: fingerprint unknown -> error.
	if err := (&CA{dir: t.TempDir()}).RemoveTrust(); err == nil {
		t.Fatal("missing ca.crt must error")
	}
	if err := RemoveTrustByCertFile(filepath.Join(t.TempDir(), "ca.crt")); err == nil {
		t.Fatal("RemoveTrustByCertFile on missing file must error")
	}
	if err := RemoveTrustByFingerprint("not-a-fingerprint"); err == nil {
		t.Fatal("invalid fingerprint must error")
	}
	if err := RemoveTrustByFingerprint(strings.Repeat("AB", 19)); err == nil {
		t.Fatal("short fingerprint must error")
	}
}

func TestRemoveTrustByCertFileUsesFingerprint(t *testing.T) {
	dir := t.TempDir()
	ca, err := EnsureCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	tp, err := FingerprintOfCertFile(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	if tp != ThumbprintSHA1(ca.Certificate()) || !validThumbprint(tp) {
		t.Fatalf("fingerprint mismatch: %s", tp)
	}
	// Garbage file: no fingerprint, error.
	garbage := filepath.Join(dir, "garbage.crt")
	os.WriteFile(garbage, []byte("nope"), 0o644)
	if _, err := FingerprintOfCertFile(garbage); err == nil {
		t.Fatal("garbage cert file must error")
	}

	calls := fakeTrustCmd(t, "windows")
	if err := RemoveTrustByCertFile(ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || (*calls)[0][0] != "certutil" ||
		!strings.Contains(strings.Join((*calls)[0], " "), "-delstore Root "+tp) {
		t.Fatalf("windows removal must be by thumbprint, got %v", *calls)
	}
	// Unloaded CA (dir only) resolves the fingerprint from disk too.
	*calls = nil
	if err := (&CA{dir: dir}).RemoveTrust(); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || !strings.Contains(strings.Join((*calls)[0], " "), tp) {
		t.Fatalf("unloaded CA removal must use on-disk fingerprint, got %v", *calls)
	}
}

func TestRemoveTrustDarwinAndUnsupported(t *testing.T) {
	ca, err := EnsureCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tp := ThumbprintSHA1(ca.Certificate())
	calls := fakeTrustCmd(t, "darwin")
	if err := ca.RemoveTrust(); err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, c := range *calls {
		joined += strings.Join(c, " ") + "\n"
	}
	if !strings.Contains(joined, "delete-certificate -Z "+tp) {
		t.Fatalf("darwin removal must be by hash, got %v", *calls)
	}
	fakeTrustCmd(t, "linux")
	if err := ca.RemoveTrust(); !errors.Is(err, ErrTrustUnsupported) {
		t.Fatalf("linux removal must be ErrTrustUnsupported, got %v", err)
	}
}

func TestNameConstraintsOnNewRoot(t *testing.T) {
	ca, err := EnsureCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := ca.Certificate()
	if !ca.NameConstrained() || !c.PermittedDNSDomainsCritical {
		t.Fatalf("new root must carry critical name constraints: %+v", c.PermittedDNSDomains)
	}
	if strings.Join(c.PermittedDNSDomains, ",") != strings.Join(PermittedDomains, ",") {
		t.Fatalf("permitted domains %v want %v", c.PermittedDNSDomains, PermittedDomains)
	}
	// A whitelist leaf verifies against the constrained root; a leaf for
	// an outside host is refused at issuance (clients would reject it).
	leaf, err := ca.LeafFor("channels.weixin.qq.com")
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := x509.ParseCertificate(leaf.Certificate[0])
	roots := x509.NewCertPool()
	roots.AddCert(c)
	if _, err := parsed.Verify(x509.VerifyOptions{DNSName: "channels.weixin.qq.com", Roots: roots}); err != nil {
		t.Fatalf("whitelist leaf must verify under constrained root: %v", err)
	}
	// Subdomain of a permitted domain (rules allow these) also verifies.
	sub, err := ca.LeafFor("x.channels.weixin.qq.com")
	if err != nil {
		t.Fatal(err)
	}
	subParsed, _ := x509.ParseCertificate(sub.Certificate[0])
	if _, err := subParsed.Verify(x509.VerifyOptions{DNSName: "x.channels.weixin.qq.com", Roots: roots}); err != nil {
		t.Fatalf("subdomain leaf must verify: %v", err)
	}
	for _, outside := range []string{"evil.com", "weixin.qq.com", "video.qq.com", "channels.weixin.qq.com.evil.com"} {
		if _, err := ca.LeafFor(outside); err == nil {
			t.Errorf("leaf for %s must be refused under name constraints", outside)
		}
	}
}
