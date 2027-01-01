package proxy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"wcd/internal/capture"
	"wcd/internal/cert"
	"wcd/internal/rules"
)

func testCA(t *testing.T) *cert.CA {
	t.Helper()
	ca, err := cert.EnsureCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// End-to-end MITM: client -> proxy (CONNECT channels.weixin.qq.com) ->
// upstream TLS JSON; body must arrive intact and capture must happen.
// dialOverride redirects the upstream leg to the test server; production
// uses the SSRF-safe dialer.
func TestMITMCapture(t *testing.T) {
	var sawProxyAuth string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawProxyAuth = r.Header.Get("Proxy-Authorization")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"objectDesc":{"desc":"端到端","media":[{"url":"https://finder.video.qq.com/v.mp4","decodeKey":42}]}}`)
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	ca := testCA(t)
	store := capture.NewStore()
	px := &Server{CA: ca, Rules: rules.Default(), Store: store,
		dialOverride: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upAddr)
		},
		upstreamTLS: &tls.Config{InsecureSkipVerify: true}, // test upstream self-signed
	}
	if err := px.Start(0); err != nil {
		t.Fatal(err)
	}
	defer px.Stop()
	if err := px.Start(0); err == nil {
		t.Fatal("second Start must fail, not leak a listener")
	}

	caPEM, err := os.ReadFile(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("CA PEM not appended")
	}
	proxyURL, _ := url.Parse("http://" + px.Addr())
	tr := &http.Transport{
		Proxy:              http.ProxyURL(proxyURL),
		ProxyConnectHeader: http.Header{"Proxy-Authorization": []string{"Basic c2VjcmV0"}},
		TLSClientConfig:    &tls.Config{RootCAs: pool},
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	req, _ := http.NewRequest("GET", "https://channels.weixin.qq.com/feed/detail", nil)
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("MITM request failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"decodeKey":42`) {
		t.Fatalf("unexpected response %d %s", resp.StatusCode, body)
	}
	if sawProxyAuth != "" {
		t.Fatalf("Proxy-Authorization leaked upstream: %q", sawProxyAuth)
	}
	got := store.List()
	if len(got) != 1 || got[0].DecodeKey != 42 || !got[0].HasKey {
		t.Fatalf("capture failed: %+v", got)
	}
	if hits, _ := px.Stats(); hits != 1 {
		t.Fatalf("hits=%d want 1", hits)
	}
}

// Large media response through MITM must stream intact (not buffered /
// truncated) and must not be inspected as JSON.
func TestMITMStreamsLargeMedia(t *testing.T) {
	payload := make([]byte, 4<<20)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	wantHash := sha256.Sum256(payload)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=100-" {
			t.Errorf("Range not forwarded: %q", r.Header.Get("Range"))
		}
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 100-%d/%d", len(payload)-1, len(payload)))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(payload[100:])
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	ca := testCA(t)
	store := capture.NewStore()
	px := &Server{CA: ca, Rules: rules.Default(), Store: store,
		dialOverride: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upAddr)
		},
		upstreamTLS: &tls.Config{InsecureSkipVerify: true},
	}
	if err := px.Start(0); err != nil {
		t.Fatal(err)
	}
	defer px.Stop()
	caPEM, _ := os.ReadFile(ca.CertPath())
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	proxyURL, _ := url.Parse("http://" + px.Addr())
	client := &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool},
	}, Timeout: 15 * time.Second}
	req, _ := http.NewRequest("GET", "https://finder.video.qq.com/v.mp4", nil)
	req.Header.Set("Range", "bytes=100-")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body after %d bytes: %v", len(body), err)
	}
	if resp.StatusCode != 206 || len(body) != len(payload)-100 {
		t.Fatalf("status=%d len=%d", resp.StatusCode, len(body))
	}
	gotHash := sha256.Sum256(append(append([]byte(nil), payload[:100]...), body...))
	if gotHash != wantHash {
		t.Fatal("streamed media corrupted")
	}
	if resp.Header.Get("Content-Range") == "" {
		t.Fatal("Content-Range stripped")
	}
	if len(store.List()) != 0 {
		t.Fatal("media response must not be captured")
	}
}

// SSRF / open-proxy refusals with the real (non-overridden) dialer.
func TestProxyRefusesSSRFAndPlainHTTP(t *testing.T) {
	px := &Server{CA: testCA(t), Rules: rules.Default(), Store: capture.NewStore()}
	if err := px.Start(0); err != nil {
		t.Fatal(err)
	}
	defer px.Stop()

	raw := func(req string) string {
		conn, err := net.DialTimeout("tcp", px.Addr(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, req)
		line, _ := bufio.NewReader(conn).ReadString('\n')
		return line
	}
	cases := []struct{ name, req, want string }{
		{"connect loopback", "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n", "502"},
		{"connect private", "CONNECT 192.168.1.1:443 HTTP/1.1\r\nHost: x\r\n\r\n", "502"},
		{"connect metadata", "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: x\r\n\r\n", "502"},
		{"connect bad port", "CONNECT example.com:22 HTTP/1.1\r\nHost: x\r\n\r\n", "403"},
		{"connect no port", "CONNECT example.com HTTP/1.1\r\nHost: x\r\n\r\n", "403"},
		{"plain http non-whitelist", "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", "403"},
		{"plain http private", "GET http://127.0.0.1/admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "403"},
	}
	for _, c := range cases {
		if line := raw(c.req); !strings.Contains(line, c.want) {
			t.Errorf("%s: got %q want status %s", c.name, line, c.want)
		}
	}
}

// Tunnel half-close: client CloseWrite after sending must not truncate
// the upstream reply; pipelined bytes after CONNECT headers are forwarded.
func TestTunnelHalfCloseAndPipelined(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		data, _ := io.ReadAll(conn) // until client half-close propagates
		io.WriteString(conn, "echo:"+string(data))
	}()
	px := &Server{CA: testCA(t), Rules: rules.Default(), Store: capture.NewStore(),
		dialOverride: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, ln.Addr().String())
		}}
	if err := px.Start(0); err != nil {
		t.Fatal(err)
	}
	defer px.Stop()

	conn, err := net.DialTimeout("tcp", px.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	// Pipelined payload in the same write as CONNECT.
	io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nPIPELINED")
	br := bufio.NewReader(conn)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status %q", status)
	}
	br.ReadString('\n') // blank line
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	out, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "echo:PIPELINED" {
		t.Fatalf("half-close/pipelined broken: %q", out)
	}
}

func TestStartStopRestart(t *testing.T) {
	px := &Server{CA: testCA(t), Rules: rules.Default(), Store: capture.NewStore()}
	if err := px.Start(0); err != nil {
		t.Fatal(err)
	}
	addr := px.Addr()
	if err := px.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := px.Stop(); err != nil {
		t.Fatalf("Stop must be idempotent: %v", err)
	}
	if px.Addr() != "" {
		t.Fatal("Addr after Stop must be empty")
	}
	if err := px.Start(0); err != nil {
		t.Fatalf("restart after Stop: %v", err)
	}
	defer px.Stop()
	if px.Addr() == "" || addr == "" {
		t.Fatal("missing addr")
	}
	// Invalid rules refuse to start.
	bad := &Server{CA: testCA(t), Rules: &rules.Rules{Version: 1, MITMHosts: []string{"com"}}, Store: capture.NewStore()}
	if err := bad.Start(0); err == nil {
		bad.Stop()
		t.Fatal("rules widening MITM to com must refuse to start")
	}
}

// L-02: upstream Transports are pooled per host (same host reuses, other
// hosts never share), and the pool map is capped.
func TestTransportPoolPerHost(t *testing.T) {
	px := &Server{}
	a1 := px.transportFor("channels.weixin.qq.com")
	a2 := px.transportFor("channels.weixin.qq.com")
	b := px.transportFor("finder.video.qq.com")
	if a1 != a2 {
		t.Fatal("same host must reuse pooled Transport")
	}
	if a1 == b {
		t.Fatal("different hosts must not share a Transport/TLS pool")
	}
	for i := 0; i < maxPooledHosts+10; i++ {
		px.transportFor(fmt.Sprintf("h%d.example.com", i))
	}
	px.mu.Lock()
	n := len(px.transports)
	px.mu.Unlock()
	if n > maxPooledHosts {
		t.Fatalf("transport pool unbounded: %d hosts", n)
	}
}

// L-02: connections beyond MaxConns get an immediate 503; a freed slot
// admits the next connection.
func TestMaxConnsRefusesBeyondCap(t *testing.T) {
	px := &Server{CA: testCA(t), Rules: rules.Default(), Store: capture.NewStore(), MaxConns: 1}
	if err := px.Start(0); err != nil {
		t.Fatal(err)
	}
	defer px.Stop()
	held, err := net.DialTimeout("tcp", px.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Partial request: handler occupies the only slot reading headers.
	io.WriteString(held, "CONNECT example.com:443 HTTP/1.1\r\n")
	time.Sleep(100 * time.Millisecond)

	second, err := net.DialTimeout("tcp", px.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	second.SetDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReader(second).ReadString('\n')
	second.Close()
	if !strings.Contains(line, "503") {
		t.Fatalf("over-cap connection: got %q want 503", line)
	}

	held.Close()
	// Slot frees asynchronously; poll until a fresh connection is served
	// (a bad-port CONNECT proves the handler ran: 403, not 503).
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", px.Addr(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, "CONNECT example.com:22 HTTP/1.1\r\nHost: x\r\n\r\n")
		line, _ = bufio.NewReader(conn).ReadString('\n')
		conn.Close()
		if strings.Contains(line, "403") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot never freed, last status %q", line)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// L-02: inspection buffering slots are bounded; exhaustion is reported
// (caller streams) instead of buffering without limit.
func TestInspectSlotBound(t *testing.T) {
	px := &Server{}
	var releases []func()
	for i := 0; i < maxInspectConcurrent; i++ {
		release, ok := px.tryInspectSlot()
		if !ok {
			t.Fatalf("slot %d should be available", i)
		}
		releases = append(releases, release)
	}
	if _, ok := px.tryInspectSlot(); ok {
		t.Fatal("inspection slots must be bounded")
	}
	releases[0]()
	release, ok := px.tryInspectSlot()
	if !ok {
		t.Fatal("released slot must be reusable")
	}
	release()
	for _, r := range releases[1:] {
		r()
	}
}

func TestIdleWatchdog(t *testing.T) {
	ctx, w, stop := newIdleWatchdogTimeout(context.Background(), 120*time.Millisecond)
	defer stop()
	// Progress keeps it alive past the original deadline.
	for i := 0; i < 3; i++ {
		time.Sleep(60 * time.Millisecond)
		w.touch()
	}
	select {
	case <-ctx.Done():
		t.Fatal("watchdog fired despite progress")
	default:
	}
	// No progress: fires.
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog never fired on idle")
	}
}
