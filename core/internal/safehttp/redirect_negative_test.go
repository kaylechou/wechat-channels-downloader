package safehttp

import (
	"net/http"
	"testing"
)

// Redirect policy negatives beyond the plain http downgrade: every hop
// must stay public https — credentialed, private, loopback and
// local-name targets are refused mid-chain, and the hop cap is exact.
func TestHTTPSRedirectPolicyNegatives(t *testing.T) {
	mk := func(u string) *http.Request {
		r, err := http.NewRequest("GET", u, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, target := range []string{
		"http://example.com/f.zip",                 // downgrade
		"https://user:pass@example.com/f.zip",      // credentials
		"https://127.0.0.1/f.zip",                  // loopback
		"https://10.1.2.3/f.zip",                   // private
		"https://169.254.169.254/latest/meta-data", // metadata
		"https://[::1]/f.zip",                      // v6 loopback
		"https://localhost/f.zip",                  // local name
		"https://mirror.local/f.zip",               // mDNS name
		"ftp://example.com/f.zip",                  // scheme swap
		"file:///etc/passwd",                       // local file
	} {
		if err := HTTPSRedirectPolicy(mk(target), []*http.Request{mk("https://example.com/start")}); err == nil {
			t.Errorf("redirect to %s must be refused", target)
		}
	}
	// Exactly at the cap: 4 prior hops may proceed, 5 may not.
	via := make([]*http.Request, 4)
	if err := HTTPSRedirectPolicy(mk("https://example.com/x"), via); err != nil {
		t.Fatalf("5th hop must be allowed: %v", err)
	}
	via = make([]*http.Request, 5)
	if err := HTTPSRedirectPolicy(mk("https://example.com/x"), via); err == nil {
		t.Fatal("6th hop must be refused")
	}
	// A client built without the https policy carries no redirect
	// guard (media downloads install their own allowlist check).
	if c := NewClient(Options{}); c.CheckRedirect != nil {
		t.Fatal("default client must not silently gain/lose redirect policy")
	}
}
