package cert

import (
	"crypto/x509"
	"os"
	"testing"
	"time"
)

func TestEnsureCAFreshAndReload(t *testing.T) {
	dir := t.TempDir()
	ca, err := EnsureCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := ca.Certificate()
	if c == nil || !c.IsCA || !c.MaxPathLenZero {
		t.Fatalf("root must be CA with pathlen 0: %+v", c)
	}
	if c.KeyUsage&x509.KeyUsageDigitalSignature != 0 {
		t.Fatal("root must not carry DigitalSignature usage")
	}
	if c.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("root must carry CertSign")
	}
	foundServerAuth := false
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth {
			foundServerAuth = true
		}
		if u == x509.ExtKeyUsageAny {
			t.Fatal("root EKU must be restricted")
		}
	}
	if !foundServerAuth {
		t.Fatal("root EKU must include ServerAuth")
	}
	if fi, _ := os.Stat(ca.KeyPath()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v want 0600", fi.Mode())
	}
	ca2, err := EnsureCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ca2.Certificate().SerialNumber.Cmp(c.SerialNumber) != 0 {
		t.Fatal("reload must return same CA, not regenerate")
	}
}

func TestEnsureCARefusesDamaged(t *testing.T) {
	// Corrupt cert: error, and files left untouched (no silent regen).
	dir := t.TempDir()
	ca, err := EnsureCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(ca.CertPath(), []byte("garbage"), 0o644)
	if _, err := EnsureCA(dir); err == nil {
		t.Fatal("corrupt CA must error")
	}
	if b, _ := os.ReadFile(ca.CertPath()); string(b) != "garbage" {
		t.Fatal("corrupt CA was silently regenerated/overwritten")
	}
	// Missing key only.
	dir2 := t.TempDir()
	ca2, _ := EnsureCA(dir2)
	os.Remove(ca2.KeyPath())
	if _, err := EnsureCA(dir2); err == nil {
		t.Fatal("partial CA must error")
	}
	// Mismatched pair: cert from one CA, key from another.
	dir3, dir4 := t.TempDir(), t.TempDir()
	ca3, _ := EnsureCA(dir3)
	ca4, _ := EnsureCA(dir4)
	key4, _ := os.ReadFile(ca4.KeyPath())
	os.WriteFile(ca3.KeyPath(), key4, 0o600)
	if _, err := EnsureCA(dir3); err == nil {
		t.Fatal("mismatched key pair must error")
	}
}

func TestLeafCacheCapAndValidation(t *testing.T) {
	ca, err := EnsureCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "*.qq.com", "no-dot", "a b.qq.com", "x.qq.com:443"} {
		if _, err := ca.LeafFor(bad); err == nil {
			t.Errorf("leaf host %q must be rejected", bad)
		}
	}
	leaf, err := ca.LeafFor("Channels.Weixin.QQ.com")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.DNSNames) != 1 || parsed.DNSNames[0] != "channels.weixin.qq.com" {
		t.Fatalf("leaf DNSNames %v", parsed.DNSNames)
	}
	if parsed.NotAfter.After(time.Now().AddDate(0, 0, 91)) {
		t.Fatal("leaf validity too long")
	}
	if err := parsed.CheckSignatureFrom(ca.Certificate()); err != nil {
		t.Fatalf("leaf not signed by CA: %v", err)
	}
	for i := 0; i < maxLeafCache+50; i++ {
		host := "h" + string(rune('a'+i%26)) + "-" + time.Duration(i).String() + ".video.qq.com"
		// Duration strings contain no dots for these values; sanitize anyway.
		if _, err := ca.LeafFor(host); err != nil {
			t.Fatal(err)
		}
	}
	ca.mu.Lock()
	n := len(ca.leafs)
	ca.mu.Unlock()
	if n > maxLeafCache {
		t.Fatalf("leaf cache over cap: %d", n)
	}
}
