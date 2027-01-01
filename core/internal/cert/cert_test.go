package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"runtime"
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
	// Production requests 0600. Windows has no Unix mode bits (Go reports
	// 0666 for any writable file; access is governed by the directory
	// ACL), so the exact-perm assertion only applies off Windows.
	wantKeyMode := os.FileMode(0o600)
	if runtime.GOOS == "windows" {
		wantKeyMode = 0o666
	}
	if fi, _ := os.Stat(ca.KeyPath()); fi.Mode().Perm() != wantKeyMode {
		t.Fatalf("key mode %v want %v", fi.Mode(), wantKeyMode)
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
		host := "h" + string(rune('a'+i%26)) + "-" + time.Duration(i).String() + ".channels.weixin.qq.com"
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
	ca.mu.Lock()
	nOrder := len(ca.order)
	ca.mu.Unlock()
	if nOrder != n {
		t.Fatalf("order/leafs desync after cap churn: %d vs %d", nOrder, n)
	}
}

func TestLegacyUnconstrainedCALoadsUntouched(t *testing.T) {
	// A pre-NameConstraints root must keep loading (no silent rotation /
	// trust deletion); it is only reported as unconstrained.
	dir := t.TempDir()
	ca, err := EnsureCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Strip constraints by reissuing the same key as an old-style root.
	legacy := *ca.Certificate()
	legacy.PermittedDNSDomains = nil
	legacy.PermittedDNSDomainsCritical = false
	der, err := x509.CreateCertificate(rand.Reader, &legacy, &legacy, &ca.key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca.CertPath(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := EnsureCA(dir)
	if err != nil {
		t.Fatalf("legacy CA must load: %v", err)
	}
	if loaded.NameConstrained() {
		t.Fatal("legacy CA must report unconstrained")
	}
	if _, err := loaded.LeafFor("channels.weixin.qq.com"); err != nil {
		t.Fatalf("legacy CA leaf: %v", err)
	}
}

func TestLeafOrderSyncOnExpiry(t *testing.T) {
	ca, err := EnsureCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Seed cache with an already-expired leaf + its order entry.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "channels.weixin.qq.com"},
		DNSNames:     []string{"channels.weixin.qq.com"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Certificate(), &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	ca.mu.Lock()
	ca.leafs["channels.weixin.qq.com"] = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ca.order = []string{"channels.weixin.qq.com"}
	ca.mu.Unlock()
	if _, err := ca.LeafFor("channels.weixin.qq.com"); err != nil {
		t.Fatal(err)
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if len(ca.order) != 1 || len(ca.leafs) != 1 || ca.order[0] != "channels.weixin.qq.com" {
		t.Fatalf("expired-leaf refresh desynced order: order=%v leafs=%d", ca.order, len(ca.leafs))
	}
}
