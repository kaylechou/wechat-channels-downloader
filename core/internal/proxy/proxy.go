// Package proxy is a local HTTPS proxy that MITMs only whitelisted
// WeChat Channels hosts (to capture detail responses) and blind-tunnels
// other CONNECT targets without decryption.
//
// Security contract (this must not become an open proxy / SSRF oracle):
//   - binds 127.0.0.1 only; Start twice is an error, Stop closes live conns;
//   - CONNECT to non-whitelist hosts is tunnelled only to public IPs on
//     ports 80/443 — loopback/private/link-local/metadata targets and
//     DNS names resolving to them are refused, and the validated IP is
//     dialed directly (no rebinding window);
//   - plain-HTTP proxying is whitelist-only;
//   - Proxy-Authorization and hop-by-hop headers are never forwarded;
//   - MITM responses are streamed; only small JSON-ish responses on
//     API-looking paths are buffered (capped) for capture inspection, so
//     media/Range traffic is never held in memory.
package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wcd/internal/capture"
	"wcd/internal/cert"
	"wcd/internal/rules"
	"wcd/internal/safehttp"
)

const (
	// maxInspectBytes caps the buffered JSON inspection copy. The cap
	// alone is not a memory bound under concurrency, so inspections are
	// additionally limited to maxInspectConcurrent at a time (worst case
	// ~4x8MiB buffered plus one decompressed copy each); responses that
	// cannot get an inspection slot are streamed uninspected instead of
	// being buffered.
	maxInspectBytes      = 8 << 20
	maxInspectConcurrent = 4
	// defaultMaxConns bounds simultaneous client connections. Beyond it
	// new connections are refused immediately with 503 (never queued),
	// so a local process cannot exhaust file descriptors/goroutines.
	defaultMaxConns = 128
	// maxPooledHosts bounds the per-host upstream Transport pool.
	maxPooledHosts   = 64
	handshakeTimeout = 30 * time.Second
	headerTimeout    = 60 * time.Second
	tunnelGrace      = 60 * time.Second
	// streamIdleTimeout cancels an upstream transfer (or tunnel) with
	// no bytes moving for this long; progress resets it, so long media
	// streams are unaffected while stalled ones cannot pin a slot.
	streamIdleTimeout = 5 * time.Minute
)

type Server struct {
	CA    *cert.CA
	Rules *rules.Rules
	Store *capture.Store
	Log   *log.Logger
	// MaxConns caps simultaneous client connections (0 = 128).
	// Connections beyond the cap get an immediate 503 and are closed.
	MaxConns int

	// Test hooks (unexported; production leaves them nil): dialOverride
	// replaces the SSRF-safe dialer, upstreamTLS overrides upstream TLS.
	dialOverride func(ctx context.Context, network, addr string) (net.Conn, error)
	upstreamTLS  *tls.Config

	mu         sync.Mutex
	ln         net.Listener
	conns      map[net.Conn]struct{}
	sem        chan struct{}
	inspectSem chan struct{}
	transports map[string]*http.Transport
	hits       int
	lastAt     time.Time
}

func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *Server) Stats() (hits int, lastAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits, s.lastAt
}

// Start listens on 127.0.0.1:port (0 = random) and serves until Stop.
// Starting an already-running server is an error (no leaked listener).
func (s *Server) Start(port int) error {
	if s.Rules == nil {
		return fmt.Errorf("代理规则未设置")
	}
	if err := s.Rules.Validate(); err != nil {
		return fmt.Errorf("代理规则不合法，拒绝启动: %w", err)
	}
	if s.CA == nil {
		return fmt.Errorf("代理 CA 未设置")
	}
	if port < 0 || port > 65535 {
		return fmt.Errorf("代理端口不合法: %d", port)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return fmt.Errorf("代理已在运行: %s", s.ln.Addr())
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	s.ln = ln
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	maxConns := s.MaxConns
	if maxConns <= 0 {
		maxConns = defaultMaxConns
	}
	if s.sem == nil || (cap(s.sem) != maxConns && len(s.sem) == 0) {
		s.sem = make(chan struct{}, maxConns)
	}
	if s.inspectSem == nil {
		s.inspectSem = make(chan struct{}, maxInspectConcurrent)
	}
	sem := s.sem
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case sem <- struct{}{}:
			default: // at capacity: refuse immediately, never queue
				conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				writeStatus(conn, http.StatusServiceUnavailable, "Service Unavailable")
				conn.Close()
				continue
			}
			s.mu.Lock()
			if s.ln != ln { // stopped meanwhile
				s.mu.Unlock()
				<-sem
				conn.Close()
				return
			}
			s.conns[conn] = struct{}{}
			s.mu.Unlock()
			go s.handle(conn, sem)
		}
	}()
	return nil
}

// Stop closes the listener and all live client connections.
func (s *Server) Stop() error {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = map[net.Conn]struct{}{}
	transports := s.transports
	s.transports = nil
	s.mu.Unlock()
	for _, tr := range transports {
		tr.CloseIdleConnections()
	}
	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		c.Close()
	}
	return err
}

func (s *Server) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.dialOverride != nil {
		return s.dialOverride(ctx, network, addr)
	}
	return rules.SafeDialContext(ctx, network, addr)
}

func (s *Server) newUpstreamTransport() *http.Transport {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.upstreamTLS != nil {
		tlsCfg = s.upstreamTLS.Clone()
	}
	// Shared safehttp factory shape; s.dial is the SSRF-checked dialer
	// (SafeDialContext in production, test override in tests) and the
	// per-host pool is larger because this transport is pooled per
	// upstream host. Compression stays off so Content-Encoding remains
	// truthful for inspect/streaming.
	return safehttp.NewTransport(safehttp.Options{
		DialContext:        s.dial,
		TLSClientConfig:    tlsCfg,
		MaxIdleConns:       32,
		MaxConnsPerHost:    32,
		DisableCompression: true,
	})
}

// transportFor returns the shared upstream Transport for one host,
// creating it on first use. Pooling is per host on purpose: each
// Transport carries its own cloned TLS config and its own connection
// pool, so connections/TLS sessions are reused across client
// connections to the same host (the previous per-connection Transport
// threw the pool away every time) while no TLS state is ever shared
// across different hosts. The pool map itself is capped; evicting a
// host only closes its idle connections, in-flight requests keep
// working on the evicted Transport.
func (s *Server) transportFor(host string) *http.Transport {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.transports == nil {
		s.transports = map[string]*http.Transport{}
	}
	if tr, ok := s.transports[host]; ok {
		return tr
	}
	if len(s.transports) >= maxPooledHosts {
		for h, tr := range s.transports { // evict one arbitrary host
			tr.CloseIdleConnections()
			delete(s.transports, h)
			break
		}
	}
	tr := s.newUpstreamTransport()
	s.transports[host] = tr
	return tr
}

// tryInspectSlot bounds concurrent inspection buffering (see
// maxInspectBytes). Callers that fail to get a slot stream instead.
func (s *Server) tryInspectSlot() (func(), bool) {
	s.mu.Lock()
	if s.inspectSem == nil {
		s.inspectSem = make(chan struct{}, maxInspectConcurrent)
	}
	sem := s.inspectSem
	s.mu.Unlock()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	default:
		return nil, false
	}
}

// idleWatchdog cancels a request context when no progress is reported
// for streamIdleTimeout. touch() is called on every chunk read/written.
type idleWatchdog struct {
	mu      sync.Mutex
	timer   *time.Timer
	timeout time.Duration
}

func newIdleWatchdog(ctx context.Context) (context.Context, *idleWatchdog, context.CancelFunc) {
	return newIdleWatchdogTimeout(ctx, streamIdleTimeout)
}

func newIdleWatchdogTimeout(ctx context.Context, timeout time.Duration) (context.Context, *idleWatchdog, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	w := &idleWatchdog{timer: time.AfterFunc(timeout, cancel), timeout: timeout}
	return ctx, w, func() {
		w.timer.Stop()
		cancel()
	}
}

func (w *idleWatchdog) touch() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.timer.Reset(w.timeout)
	w.mu.Unlock()
}

// progressConn reports write progress to the watchdog and bounds each
// individual write, so a client that stops reading cannot pin the
// connection (and its concurrency slot) forever.
type progressConn struct {
	net.Conn
	watchdog *idleWatchdog
}

func (c *progressConn) Write(p []byte) (int, error) {
	c.Conn.SetWriteDeadline(time.Now().Add(streamIdleTimeout))
	n, err := c.Conn.Write(p)
	c.Conn.SetWriteDeadline(time.Time{})
	if n > 0 {
		c.watchdog.touch()
	}
	return n, err
}

// progressReader reports upload progress to the idle watchdog, so a
// long request-body upload with no response yet is not mistaken for a
// stalled transfer.
type progressReader struct {
	io.ReadCloser
	watchdog *idleWatchdog
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		r.watchdog.touch()
	}
	return n, err
}

func wrapBody(body io.ReadCloser, watchdog *idleWatchdog) io.ReadCloser {
	if body == nil {
		return nil
	}
	return &progressReader{ReadCloser: body, watchdog: watchdog}
}

// bufferedConn replays bytes already buffered by the CONNECT reader
// (pipelined ClientHello) before reading from the socket.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func writeStatus(client net.Conn, code int, text string) {
	fmt.Fprintf(client, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code, text)
}

func (s *Server) handle(client net.Conn, sem chan struct{}) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, client)
		s.mu.Unlock()
		client.Close()
		<-sem
	}()
	client.SetReadDeadline(time.Now().Add(headerTimeout))
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	client.SetReadDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		s.handleConnect(client, br, req)
		return
	}
	s.forwardHTTP(client, br, req)
}

// parseConnectTarget validates a CONNECT authority: host:port, port 80/443.
func parseConnectTarget(authority string) (host string, port int, err error) {
	h, p, err := net.SplitHostPort(strings.TrimSpace(authority))
	if err != nil {
		return "", 0, fmt.Errorf("CONNECT 目标不合法")
	}
	port, err = strconv.Atoi(p)
	if err != nil || (port != 443 && port != 80) {
		return "", 0, fmt.Errorf("CONNECT 只允许 80/443 端口")
	}
	host = rules.NormalizeHost(h)
	if host == "" || strings.ContainsAny(host, " \t\r\n\x00/@") {
		return "", 0, fmt.Errorf("CONNECT 主机不合法")
	}
	return host, port, nil
}

func (s *Server) handleConnect(client net.Conn, br *bufio.Reader, req *http.Request) {
	authority := req.URL.Host
	if authority == "" {
		authority = req.Host
	}
	host, port, err := parseConnectTarget(authority)
	if err != nil {
		writeStatus(client, http.StatusForbidden, "Forbidden")
		return
	}
	if !s.Rules.IsMITMHost(host) {
		s.tunnel(client, br, net.JoinHostPort(host, strconv.Itoa(port)))
		return
	}
	if port != 443 {
		writeStatus(client, http.StatusForbidden, "Forbidden")
		return
	}
	leaf, err := s.CA.LeafFor(host)
	if err != nil {
		s.logf("leaf cert %s: %v", host, err)
		writeStatus(client, http.StatusBadGateway, "Bad Gateway")
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	// Preserve any pipelined ClientHello bytes sitting in br.
	conn := &bufferedConn{Conn: client, r: br}
	tlsConn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	tlsConn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := tlsConn.Handshake(); err != nil {
		s.logf("tls handshake %s: %v", host, err)
		return
	}
	tlsConn.SetDeadline(time.Time{})
	defer tlsConn.Close()
	s.serveMITM(tlsConn, host)
}

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// stripHopHeaders removes hop-by-hop headers including any named by the
// Connection header, plus Proxy-Authorization (never forwarded upstream).
func stripHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				h.Del(tok)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

// serveMITM forwards decrypted requests upstream, streaming bodies in both
// directions. Only small JSON-ish API responses are buffered for inspect.
func (s *Server) serveMITM(conn net.Conn, hostname string) {
	br := bufio.NewReader(conn)
	transport := s.transportFor(hostname)
	pconn := &progressConn{Conn: conn}
	for {
		conn.SetReadDeadline(time.Now().Add(headerTimeout))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		conn.SetReadDeadline(time.Time{})
		// The decrypted request must target this MITM host, not somewhere else.
		if req.URL.Host != "" && rules.NormalizeHost(req.URL.Host) != hostname {
			writeStatus(conn, http.StatusForbidden, "Forbidden")
			return
		}
		upURL := *req.URL // clone: never mutate the client's request
		upURL.Scheme = "https"
		upURL.Host = hostname
		ctx, watchdog, stopWatchdog := newIdleWatchdog(context.Background())
		pconn.watchdog = watchdog
		up := (&http.Request{
			Method:        req.Method,
			URL:           &upURL,
			Header:        req.Header.Clone(),
			Body:          wrapBody(req.Body, watchdog), // streamed, not buffered
			ContentLength: req.ContentLength,
			Host:          hostname,
		}).WithContext(ctx)
		stripHopHeaders(up.Header)
		resp, err := transport.RoundTrip(up)
		if err != nil {
			stopWatchdog()
			s.logf("upstream %s: %v", hostname, err)
			writeStatus(conn, http.StatusBadGateway, "Bad Gateway")
			return
		}
		err = s.writeMITMResponse(pconn, hostname, req, resp, watchdog)
		stopWatchdog()
		resp.Body.Close()
		if err != nil {
			return
		}
		if req.Close || resp.Close {
			return
		}
	}
}

func (s *Server) writeMITMResponse(conn net.Conn, hostname string, req *http.Request, resp *http.Response, watchdog *idleWatchdog) error {
	inspectable := resp.StatusCode == http.StatusOK &&
		(strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "json") ||
			s.Rules.LooksLikeAPI(req.URL.Path)) &&
		!strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "video") &&
		resp.ContentLength <= maxInspectBytes // -1 (chunked) allowed, capped while reading
	if inspectable {
		// Bound total inspection memory: without a slot, stream
		// uninspected rather than buffering another 8MiB.
		if release, ok := s.tryInspectSlot(); ok {
			defer release()
		} else {
			inspectable = false
		}
	}

	out := &http.Response{
		Status:        resp.Status,
		StatusCode:    resp.StatusCode,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        resp.Header.Clone(),
		ContentLength: resp.ContentLength,
		Request:       req,
	}
	stripHopHeaders(out.Header)
	out.Header.Del("Content-Length") // re-framed by Response.Write from ContentLength
	frameResponse(out, req)

	if !inspectable {
		out.Body = resp.Body // streamed; media/Range never buffered
		return out.Write(conn)
	}
	// Buffer at most the inspect cap; if the body is larger, stream the
	// buffered prefix plus the remainder without holding it all. Read
	// in chunks so progress keeps the idle watchdog from firing.
	buf, err := readCapped(resp.Body, maxInspectBytes+1, watchdog)
	if err != nil {
		return err
	}
	if int64(len(buf)) > maxInspectBytes {
		out.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), resp.Body))
		return out.Write(conn)
	}
	s.inspect(hostname, req.URL.Path, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Encoding"), buf)
	out.Body = io.NopCloser(bytes.NewReader(buf))
	out.ContentLength = int64(len(buf))
	return out.Write(conn)
}

// readCapped reads up to limit bytes, reporting progress per chunk.
func readCapped(r io.Reader, limit int64, watchdog *idleWatchdog) ([]byte, error) {
	var buf bytes.Buffer
	chunk := make([]byte, 64<<10)
	for int64(buf.Len()) < limit {
		want := chunk
		if rem := limit - int64(buf.Len()); rem < int64(len(want)) {
			want = want[:rem]
		}
		n, err := r.Read(want)
		if n > 0 {
			buf.Write(want[:n])
			watchdog.touch()
		}
		if err == io.EOF {
			return buf.Bytes(), nil
		}
		if err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// frameResponse ensures a body of unknown length is chunked; without it
// http.Response.Write emits neither Content-Length nor chunked framing
// and the client hangs waiting for EOF on a keep-alive connection.
func frameResponse(out *http.Response, req *http.Request) {
	if out.ContentLength >= 0 {
		return
	}
	if req != nil && req.Method == http.MethodHead {
		return
	}
	switch out.StatusCode {
	case http.StatusNoContent, http.StatusNotModified:
		return
	}
	if out.StatusCode >= 100 && out.StatusCode < 200 {
		return
	}
	out.TransferEncoding = []string{"chunked"}
}

func (s *Server) inspect(host, path, contentType, encoding string, body []byte) {
	if len(body) == 0 || len(body) > maxInspectBytes || s.Store == nil {
		return
	}
	if !strings.Contains(strings.ToLower(contentType), "json") && !s.Rules.LooksLikeAPI(path) {
		return
	}
	data := body
	if strings.Contains(strings.ToLower(encoding), "gzip") {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return
		}
		data, err = io.ReadAll(io.LimitReader(zr, maxInspectBytes+1))
		zr.Close()
		if err != nil || len(data) > maxInspectBytes {
			return
		}
	}
	items, err := capture.ParseJSON(data, host)
	if err != nil || len(items) == 0 {
		return
	}
	added := s.Store.Add(items)
	s.mu.Lock()
	s.hits += len(added)
	s.lastAt = time.Now()
	s.mu.Unlock()
	for _, it := range added {
		s.logf("捕获视频: %s (key=%v, host=%s)", it.Title, it.HasKey, host)
	}
}

// activityConn records byte movement in either tunnel direction, so
// the idle watchdog judges the tunnel as a whole: a long upload with
// no download bytes (or vice versa) is activity, not a stall.
type activityConn struct {
	net.Conn
	last *atomic.Int64 // unix nano of last byte moved
}

func (c *activityConn) touch() { c.last.Store(time.Now().UnixNano()) }

func (c *activityConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func (c *activityConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func (c *activityConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// tunnel blind-forwards to a validated public target with half-close
// propagation: EOF in one direction CloseWrites the peer and the other
// direction is given a grace period to finish instead of being truncated.
func (s *Server) tunnel(client net.Conn, br *bufio.Reader, target string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	upstream, err := s.dial(ctx, "tcp", target)
	cancel()
	if err != nil {
		s.logf("tunnel dial %s: %v", target, err)
		writeStatus(client, http.StatusBadGateway, "Bad Gateway")
		return
	}
	defer upstream.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	up := &activityConn{Conn: upstream, last: &last}
	down := &activityConn{Conn: client, last: &last}
	// Idle watchdog: no bytes in either direction for
	// streamIdleTimeout tears the tunnel down instead of pinning its
	// concurrency slot forever.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopWatch:
				return
			case now := <-ticker.C:
				if now.Sub(time.Unix(0, last.Load())) > streamIdleTimeout {
					upstream.Close()
					client.Close()
					return
				}
			}
		}
	}()
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(up, br) // includes pipelined bytes
		up.CloseWrite()
		done <- struct{}{}
	}()
	go func() {
		io.Copy(down, up)
		down.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(tunnelGrace):
	}
}

// forwardHTTP handles plain-HTTP proxy requests: whitelist hosts only,
// streamed both ways, credentials/hop headers stripped.
func (s *Server) forwardHTTP(client net.Conn, br *bufio.Reader, req *http.Request) {
	if req.URL == nil || req.URL.Scheme != "http" || req.URL.Host == "" {
		writeStatus(client, http.StatusBadRequest, "Bad Request")
		return
	}
	host := rules.NormalizeHost(req.URL.Host)
	if !s.Rules.IsMITMHost(host) && !s.Rules.IsMediaHost(host) {
		writeStatus(client, http.StatusForbidden, "Forbidden")
		return
	}
	if p := req.URL.Port(); p != "" && p != "80" {
		writeStatus(client, http.StatusForbidden, "Forbidden")
		return
	}
	ctx, watchdog, stopWatchdog := newIdleWatchdog(context.Background())
	defer stopWatchdog()
	up := (&http.Request{
		Method:        req.Method,
		URL:           req.URL,
		Header:        req.Header.Clone(),
		Body:          wrapBody(req.Body, watchdog),
		ContentLength: req.ContentLength,
		Host:          req.URL.Host,
	}).WithContext(ctx)
	stripHopHeaders(up.Header)
	resp, err := s.transportFor(host).RoundTrip(up)
	if err != nil {
		writeStatus(client, http.StatusBadGateway, "Bad Gateway")
		return
	}
	defer resp.Body.Close()
	out := &http.Response{
		Status: resp.Status, StatusCode: resp.StatusCode,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: resp.Header.Clone(), Body: resp.Body,
		ContentLength: resp.ContentLength, Request: req,
	}
	stripHopHeaders(out.Header)
	out.Header.Del("Content-Length")
	frameResponse(out, req)
	out.Write(&progressConn{Conn: client, watchdog: watchdog})
}

func (s *Server) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log.Printf(format, args...)
	}
}
