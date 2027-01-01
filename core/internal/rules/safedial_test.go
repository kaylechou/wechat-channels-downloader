package rules

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// SafeDialContext must refuse every non-public literal before dialing
// (SSRF floor), including cloud-metadata, CGNAT, documentation and
// IPv4-mapped forms, plus zoned and malformed addresses.
func TestSafeDialRefusesPrivateLiterals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, addr := range []string{
		"127.0.0.1:80", "127.1.2.3:443", "10.0.0.5:80", "172.16.0.1:80",
		"192.168.1.1:80", "169.254.169.254:80", "100.64.0.1:80",
		"0.0.0.0:80", "192.0.2.1:80", "198.51.100.1:80", "203.0.113.1:80",
		"198.18.0.1:80", "240.0.0.1:80", "255.255.255.255:80",
		"[::1]:80", "[::]:80", "[fe80::1]:80", "[fd00::1]:80",
		"[ff02::1]:80", "[2001:db8::1]:80", "[::ffff:127.0.0.1]:80",
		"[::ffff:10.0.0.1]:80", "[fe80::1%eth0]:80",
	} {
		conn, err := SafeDialContext(ctx, "tcp", addr)
		if err == nil {
			conn.Close()
			t.Errorf("SafeDialContext(%s) must be refused", addr)
		}
	}
	for _, addr := range []string{"", "no-port", ":80", "127.0.0.1:", "host:80:90"} {
		if conn, err := SafeDialContext(ctx, "tcp", addr); err == nil {
			conn.Close()
			t.Errorf("SafeDialContext(%q) must be refused as malformed", addr)
		}
	}
}

// A name resolving to a loopback address is refused on the resolved
// IP (DNS-rebinding floor), not trusted by name.
func TestSafeDialRefusesLocalhostName(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := SafeDialContext(ctx, "tcp", "localhost:80")
	if err == nil {
		conn.Close()
		t.Fatal("localhost must be refused after resolution")
	}
	if !strings.Contains(err.Error(), "非公网") && !strings.Contains(err.Error(), "localhost") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestForbiddenIPForms(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
		"100.127.255.255", "fec0::1", "100::1",
	} {
		if !ForbiddenIP(net.ParseIP(s)) {
			t.Errorf("ForbiddenIP(%s) must be true", s)
		}
	}
	if ForbiddenIP(nil) != true {
		t.Error("nil IP must be forbidden")
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if ForbiddenIP(net.ParseIP(s)) {
			t.Errorf("ForbiddenIP(%s) must be false (public)", s)
		}
	}
}
