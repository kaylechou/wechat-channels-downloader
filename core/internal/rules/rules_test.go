package rules

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeRules(t *testing.T, r *Rules) string {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadRequiresPinnedKeyAndSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := Default()
	p := writeRules(t, r)
	if _, err := Load(p, nil); err == nil {
		t.Fatal("nil pubkey must not skip verification")
	}
	if _, err := Load(p, ed25519.PublicKey{1, 2, 3}); err == nil {
		t.Fatal("wrong-length pubkey must fail (and not panic)")
	}
	if _, err := Load(p, pub); err == nil {
		t.Fatal("unsigned rules must fail")
	}
	r.Sign(priv)
	p = writeRules(t, r)
	got, err := Load(p, pub)
	if err != nil {
		t.Fatalf("signed rules must load: %v", err)
	}
	if got.Version != r.Version || !got.IsMITMHost("channels.weixin.qq.com:443") {
		t.Fatalf("bad loaded rules %+v", got)
	}
	// Tamper after signing.
	r.MITMHosts = append(r.MITMHosts, "evil.video.qq.com")
	if _, err := Load(writeRules(t, r), pub); err == nil {
		t.Fatal("tampered rules must fail verification")
	}
	// Wrong key.
	pub2, _, _ := ed25519.GenerateKey(nil)
	r2 := Default()
	r2.Sign(priv)
	if _, err := Load(writeRules(t, r2), pub2); err == nil {
		t.Fatal("wrong pinned key must fail")
	}
	if _, err := LoadPinned(p); err == nil {
		t.Fatal("LoadPinned without pinned key must fail closed")
	}
}

func TestValidateRejectsWidening(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("default rules must validate: %v", err)
	}
	bad := []string{
		"com", "qq.com", "video.qq.com", "weixin.qq.com", "weixin.qq.com.evil.com", "evil.com",
		"*.video.qq.com", "127.0.0.1", "video.qq.com:443",
		"VIDEO.QQ.COM", "a_b.video.qq.com", "-x.video.qq.com",
		"finder.video.qq.com.", "localhost",
	}
	for _, h := range bad {
		r := Default()
		r.MITMHosts = []string{h}
		if err := r.Validate(); err == nil {
			t.Errorf("MITM host %q must be rejected", h)
		}
	}
	// Even correctly signed, widening rules are rejected at Load.
	pub, priv, _ := ed25519.GenerateKey(nil)
	r := Default()
	r.MITMHosts = []string{"com"}
	r.Sign(priv)
	if _, err := Load(writeRules(t, r), pub); err == nil {
		t.Fatal("signed com-widening rules must be rejected")
	}
	r = Default()
	r.MediaHosts = []string{"evil.com"}
	r.Sign(priv)
	if _, err := Load(writeRules(t, r), pub); err == nil {
		t.Fatal("signed evil media host must be rejected")
	}
	// Suffix matching is label-boundary aware.
	d := Default()
	if d.IsMITMHost("evilchannels.weixin.qq.com") {
		t.Fatal("label-boundary lookalike must not match")
	}
	if !d.IsMITMHost("x.channels.weixin.qq.com") {
		t.Fatal("subdomain of MITM host should match")
	}
	if d.IsMITMHost("channels.weixin.qq.com.evil.com") {
		t.Fatal("lookalike suffix must not match")
	}
	if d.IsMITMHost("notchannels.weixin.qq.com.evil.com") {
		t.Fatal("lookalike must not match")
	}
}

func TestForbiddenIP(t *testing.T) {
	forbidden := []string{
		"127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "fe80::1", "fd00:ec2::254", "0.0.0.0",
		"100.64.0.1", "192.0.2.1", "198.18.0.1", "224.0.0.1",
		"255.255.255.255", "::ffff:127.0.0.1",
	}
	for _, s := range forbidden {
		if !ForbiddenIP(net.ParseIP(s)) {
			t.Errorf("%s must be forbidden", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if ForbiddenIP(net.ParseIP(s)) {
			t.Errorf("%s must be allowed", s)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, addr := range []string{"127.0.0.1:443", "169.254.169.254:80", "[::1]:443", "localhost:443"} {
		conn, err := SafeDialContext(ctx, "tcp", addr)
		if err == nil {
			conn.Close()
			t.Errorf("SafeDialContext(%s) must refuse", addr)
		}
	}
}
