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
	"time"

	"wcd/internal/capture"
	"wcd/internal/cert"
	"wcd/internal/rules"
)

const (
	maxInspectBytes  = 8 << 20
	handshakeTimeout = 30 * time.Second
	headerTimeout    = 60 * time.Second
	tunnelGrace      = 60 * time.Second
)

type Server struct {
	CA    *cert.CA
	Rules *rules.Rules
	Store *capture.Store
	Log   *log.Logger

	// Test hooks (unexported; production leaves them nil): dialOverride
	// replaces the SSRF-safe dialer, upstreamTLS overrides upstream TLS.
	dialOverride func(ctx context.Context, network, addr string) (net.Conn, error)
	upstreamTLS  *tls.Config

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
	hits   int
	lastAt time.Time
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
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.ln != ln { // stopped meanwhile
				s.mu.Unlock()
				conn.Close()
				return
			}
			s.conns[conn] = struct{}{}
			s.mu.Unlock()
			go s.handle(conn)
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
	s.mu.Unlock()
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

func (s *Server) upstreamTransport() *http.Transport {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.upstreamTLS != nil {
		tlsCfg = s.upstreamTLS.Clone()
	}
	return &http.Transport{
		DialContext:           s.dial,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 5 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   4,
		DisableCompression:    true, // keep Content-Encoding truthful for inspect/streaming
		Proxy:                 nil,  // never chain through env proxies
	}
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

func (s *Server) handle(client net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, client)
		s.mu.Unlock()
		client.Close()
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
	transport := s.upstreamTransport()
	defer transport.CloseIdleConnections()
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
		up := &http.Request{
			Method:        req.Method,
			URL:           req.URL,
			Header:        req.Header.Clone(),
			Body:          req.Body, // streamed, not buffered
			ContentLength: req.ContentLength,
			Host:          hostname,
		}
		stripHopHeaders(up.Header)
		up.URL.Scheme = "https"
		up.URL.Host = hostname
		resp, err := transport.RoundTrip(up)
		if err != nil {
			s.logf("upstream %s: %v", hostname, err)
			writeStatus(conn, http.StatusBadGateway, "Bad Gateway")
			return
		}
		if err := s.writeMITMResponse(conn, hostname, req, resp); err != nil {
			resp.Body.Close()
			return
		}
		resp.Body.Close()
		if req.Close || resp.Close {
			return
		}
	}
}

func (s *Server) writeMITMResponse(conn net.Conn, hostname string, req *http.Request, resp *http.Response) error {
	inspectable := resp.StatusCode == http.StatusOK &&
		(strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "json") ||
			s.Rules.LooksLikeAPI(req.URL.Path)) &&
		!strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "video") &&
		resp.ContentLength <= maxInspectBytes // -1 (chunked) allowed, capped while reading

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
	// buffered prefix plus the remainder without holding it all.
	buf, err := io.ReadAll(io.LimitReader(resp.Body, maxInspectBytes+1))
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
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(upstream, br) // includes pipelined bytes
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		io.Copy(client, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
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
	up := &http.Request{
		Method:        req.Method,
		URL:           req.URL,
		Header:        req.Header.Clone(),
		Body:          req.Body,
		ContentLength: req.ContentLength,
		Host:          req.URL.Host,
	}
	stripHopHeaders(up.Header)
	transport := s.upstreamTransport()
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(up)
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
	out.Write(client)
}

func (s *Server) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log.Printf(format, args...)
	}
}
