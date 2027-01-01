// Package safehttp is the single factory for every outbound HTTP client
// in the core. Before this package each subsystem hand-built its own
// http.Transport (proxy upstream, media download, FFmpeg update, release
// update) and the copies drifted: different timeouts, missing connection
// caps, one weaker redirect validator. All of them now go through
// NewTransport/NewClient so the safety floor cannot diverge again:
//
//   - dialing always uses rules.SafeDialContext (resolved-IP SSRF check,
//     validated IP dialed directly) unless a caller injects an equally
//     checked dialer (the MITM upstream, which adds a test override);
//   - Proxy is always nil: environment/system proxies never reroute core
//     traffic (the system proxy points at our own MITM during capture);
//   - every transport carries handshake/header/idle timeouts and finite
//     idle/total connection caps;
//   - update-style clients additionally refuse non-https, credentialed,
//     loopback/private or local-name redirect targets.
//
// Callers still validate their initial URL and response semantics
// (allowed CDN hosts, sha256, size caps); this package owns transport
// shape only. http.DefaultClient / bare http.Transport literals outside
// this package (and tests) are a regression.
package safehttp

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"wcd/internal/rules"
)

// Options tunes a client/transport. Zero values get the safe defaults
// documented on NewTransport; callers override only what their traffic
// shape genuinely needs (e.g. the MITM upstream's larger pool).
type Options struct {
	// Timeout is the whole-request client timeout (0 = none; only for
	// streaming traffic guarded by its own idle watchdog).
	Timeout time.Duration
	// ResponseHeaderTimeout bounds waiting for response headers
	// (0 = 30s default).
	ResponseHeaderTimeout time.Duration
	// MaxIdleConns / MaxIdleConnsPerHost / MaxConnsPerHost cap the pool
	// (0 = 16 / 4 / 8). MaxConnsPerHost is the hard concurrency ceiling
	// per host: excess requests queue inside the transport instead of
	// opening unbounded sockets.
	MaxIdleConns        int
	MaxIdleConnsPerHost int
	MaxConnsPerHost     int
	// DisableCompression keeps Content-Encoding truthful for traffic
	// that is inspected or streamed through (MITM upstream).
	DisableCompression bool
	// TLSClientConfig overrides the default (TLS 1.2 floor). Callers
	// must not set InsecureSkipVerify outside tests.
	TLSClientConfig *tls.Config
	// DialContext overrides rules.SafeDialContext. Only for callers
	// whose dialer performs the same resolved-IP check (MITM upstream
	// test override); production code leaves this nil.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// HTTPSOnlyRedirects installs the update-style redirect policy:
	// at most 5 hops, every hop ValidateHTTPSURL-clean.
	HTTPSOnlyRedirects bool
	// CheckRedirect, when set, wins over HTTPSOnlyRedirects (media
	// downloads re-validate the CDN allowlist per hop instead).
	CheckRedirect func(req *http.Request, via []*http.Request) error
}

// NewTransport builds the one transport shape. It is never the default
// transport and never honours proxy environment variables.
func NewTransport(opts Options) *http.Transport {
	dial := opts.DialContext
	if dial == nil {
		dial = rules.SafeDialContext
	}
	tlsCfg := opts.TLSClientConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	headerTimeout := opts.ResponseHeaderTimeout
	if headerTimeout <= 0 {
		headerTimeout = 30 * time.Second
	}
	maxIdle := opts.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 16
	}
	maxIdlePerHost := opts.MaxIdleConnsPerHost
	if maxIdlePerHost <= 0 {
		maxIdlePerHost = 4
	}
	maxConnsPerHost := opts.MaxConnsPerHost
	if maxConnsPerHost <= 0 {
		maxConnsPerHost = 8
	}
	return &http.Transport{
		DialContext:           dial,
		Proxy:                 nil, // never chain through env/system proxies
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		ExpectContinueTimeout: 5 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          maxIdle,
		MaxIdleConnsPerHost:   maxIdlePerHost,
		MaxConnsPerHost:       maxConnsPerHost,
		DisableCompression:    opts.DisableCompression,
		ForceAttemptHTTP2:     true,
	}
}

// NewClient builds a client on NewTransport with the redirect policy
// from opts. Prefer SharedClient for repeated short requests so the
// connection pool is reused instead of rebuilt (and leaked) per call.
func NewClient(opts Options) *http.Client {
	c := &http.Client{Transport: NewTransport(opts), Timeout: opts.Timeout}
	switch {
	case opts.CheckRedirect != nil:
		c.CheckRedirect = opts.CheckRedirect
	case opts.HTTPSOnlyRedirects:
		c.CheckRedirect = HTTPSRedirectPolicy
	}
	return c
}

// HTTPSRedirectPolicy is the shared redirect guard for update traffic:
// at most 5 hops and every hop must stay on a public https URL.
func HTTPSRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("重定向次数过多")
	}
	return ValidateHTTPSURL(req.URL.String())
}

var shared sync.Map // string -> *http.Client

// SharedClient returns the process-wide client for key, building it from
// opts on first use (later opts for the same key are ignored, so a key
// must name one traffic shape, e.g. "update-check-20s"). Pooling one
// client per shape bounds total sockets and reuses connections; the
// per-host cap inside the transport bounds concurrency.
func SharedClient(key string, opts Options) *http.Client {
	if c, ok := shared.Load(key); ok {
		return c.(*http.Client)
	}
	c := NewClient(opts)
	actual, _ := shared.LoadOrStore(key, c)
	return actual.(*http.Client)
}

// ValidateHTTPSURL requires an https URL with a public host: no
// credentials, no loopback/private/link-local IP literal, no local
// hostname. DNS names are additionally checked on the resolved IP by
// SafeDialContext at dial time, so a name that later resolves private
// is still refused.
func ValidateHTTPSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("只允许 https 公网地址: %q", raw)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("地址缺少主机: %q", raw)
	}
	if ip := net.ParseIP(host); ip != nil {
		if rules.ForbiddenIP(ip) {
			return fmt.Errorf("拒绝回环/私网地址: %q", raw)
		}
		return nil
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return fmt.Errorf("拒绝本地主机名: %q", raw)
	}
	return nil
}

// Limiter bounds how many operations run at once. It is the shared
// concurrency primitive for work the transport caps cannot see (API
// handlers, update downloads): excess callers either queue with ctx
// cancellation (Acquire) or fail fast (TryAcquire) instead of piling
// up unbounded goroutines/sockets.
type Limiter struct {
	sem chan struct{}
}

// NewLimiter returns a limiter admitting n concurrent holders (n<1 = 1).
func NewLimiter(n int) *Limiter {
	if n < 1 {
		n = 1
	}
	return &Limiter{sem: make(chan struct{}, n)}
}

// Acquire takes a slot, honouring ctx while queued. The returned
// release must be called exactly once.
func (l *Limiter) Acquire(ctx context.Context) (func(), error) {
	select {
	case l.sem <- struct{}{}:
		return func() { <-l.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TryAcquire takes a slot without queueing; ok=false means the cap is
// already reached and the caller should shed load (e.g. HTTP 503).
func (l *Limiter) TryAcquire() (release func(), ok bool) {
	select {
	case l.sem <- struct{}{}:
		return func() { <-l.sem }, true
	default:
		return nil, false
	}
}

// Cap reports the configured concurrency ceiling.
func (l *Limiter) Cap() int { return cap(l.sem) }
