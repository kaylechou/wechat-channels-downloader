package safehttp

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// The factory floor: safe dialer, no proxy chaining, finite caps and
// timeouts on every transport, whatever the caller asked for.
func TestNewTransportSafetyFloor(t *testing.T) {
	tr := NewTransport(Options{})
	if tr.DialContext == nil {
		t.Fatal("DialContext must default to the SSRF-safe dialer")
	}
	if tr.Proxy != nil {
		t.Fatal("Proxy must be nil (no env/system proxy chaining)")
	}
	if tr.MaxConnsPerHost <= 0 || tr.MaxIdleConns <= 0 || tr.MaxIdleConnsPerHost <= 0 {
		t.Fatalf("connection caps must be finite: %+v", tr)
	}
	if tr.TLSHandshakeTimeout <= 0 || tr.ResponseHeaderTimeout <= 0 || tr.IdleConnTimeout <= 0 {
		t.Fatalf("timeouts must be finite: %+v", tr)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("TLS config must verify certificates")
	}
	// Caller overrides are honoured but cannot remove the floor.
	tr = NewTransport(Options{MaxConnsPerHost: 32, ResponseHeaderTimeout: time.Second})
	if tr.MaxConnsPerHost != 32 || tr.ResponseHeaderTimeout != time.Second {
		t.Fatalf("overrides not honoured: %+v", tr)
	}
	if tr.Proxy != nil || tr.DialContext == nil {
		t.Fatal("overrides must not drop the safety floor")
	}
}

func TestValidateHTTPSURL(t *testing.T) {
	for _, bad := range []string{
		"http://example.com/f.zip", "https://127.0.0.1/f.zip",
		"https://10.0.0.1/f.zip", "https://[::1]/f.zip",
		"https://user:pass@example.com/f.zip", "https://localhost/f.zip",
		"https://host.local/f.zip", "https://host.internal/f.zip",
		"file:///etc/passwd", "", "https:///no-host",
	} {
		if err := ValidateHTTPSURL(bad); err == nil {
			t.Errorf("must reject %q", bad)
		}
	}
	if err := ValidateHTTPSURL("https://github.com/a/b/releases/download/v1/f.zip"); err != nil {
		t.Errorf("public https must pass: %v", err)
	}
}

func TestHTTPSRedirectPolicy(t *testing.T) {
	mk := func(u string) *http.Request {
		r, _ := http.NewRequest("GET", u, nil)
		return r
	}
	if err := HTTPSRedirectPolicy(mk("https://example.com/x"), nil); err != nil {
		t.Fatal(err)
	}
	if err := HTTPSRedirectPolicy(mk("http://example.com/x"), nil); err == nil {
		t.Fatal("http redirect hop must be refused")
	}
	via := make([]*http.Request, 5)
	if err := HTTPSRedirectPolicy(mk("https://example.com/x"), via); err == nil {
		t.Fatal("6th hop must be refused")
	}
	c := NewClient(Options{HTTPSOnlyRedirects: true, Timeout: time.Second})
	if c.CheckRedirect == nil || c.Timeout != time.Second {
		t.Fatal("client must carry redirect policy and timeout")
	}
}

func TestSharedClientReusesPool(t *testing.T) {
	a := SharedClient("test-shape", Options{Timeout: time.Second})
	b := SharedClient("test-shape", Options{Timeout: time.Hour})
	if a != b {
		t.Fatal("same key must return the same pooled client")
	}
}

func TestLimiterCapsConcurrency(t *testing.T) {
	l := NewLimiter(2)
	r1, ok1 := l.TryAcquire()
	_, ok2 := l.TryAcquire()
	if !ok1 || !ok2 {
		t.Fatal("first two acquisitions must succeed")
	}
	if _, ok := l.TryAcquire(); ok {
		t.Fatal("third acquisition beyond cap must fail fast")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := l.Acquire(ctx); err == nil {
		t.Fatal("queued Acquire must honour ctx cancellation at cap")
	}
	r1()
	release, err := l.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	release()
	if l.Cap() != 2 {
		t.Fatalf("cap = %d", l.Cap())
	}
}
