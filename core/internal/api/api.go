// Package api exposes the core to the Qt UI over loopback HTTP with a
// per-run token. Field names are unified with the Qt UI and detect.Report:
// wechat_found/wechat_version, render_path, proxy_running/proxy_addr/
// system_proxy_set/capturing, ca_exists/cert_trusted (existence of the local
// CA files is NOT trust), captures carry duration_sec/quality_label/
// size_bytes, tasks carry error/out_files/output_path/speed_bps.
//
// Capture start/stop really drive the OS: start ensures the CA, installs
// trust, starts the proxy and points the system proxy at it (backing up the
// previous setting); stop/uninstall restore the system proxy first and only
// then stop the proxy. Any failure is reported as ok:false with the partial
// state, never as success.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"wcd/internal/capture"
	"wcd/internal/cert"
	"wcd/internal/detect"
	"wcd/internal/diag"
	"wcd/internal/download"
	"wcd/internal/ffmpeg"
	"wcd/internal/proxy"
	"wcd/internal/rules"
	"wcd/internal/safehttp"
	"wcd/internal/update"
)

// Version is the single version string for core and UI. Release builds
// MUST inject it (-ldflags -X wcd/internal/api.Version=<x.y.z>, same
// value passed to CMake -DWCD_VERSION and NSIS /DVERSION); the literal
// below is only the local-dev fallback. It was a const 0.1.0 through
// the 0.1.2 package, so the installed app reported 0.1.0 (user device
// screenshot 2027-01-01) and update checks always saw a newer release.
var Version = "0.1.5"

// BuildID identifies the exact build (injected at release build time via
// -ldflags -X wcd/internal/api.BuildID=<id>); "dev" for local builds.
// Version alone cannot distinguish rebuilds, so packages and the
// WCD_READY line carry both.
var BuildID = "dev"

const maxBodyBytes = 64 << 10

type Server struct {
	Token     string
	Store     *capture.Store
	Proxy     *proxy.Server
	Downloads *download.Manager // default save-dir manager; never mutated per request
	Rules     *rules.Rules
	CA        *cert.CA // may be nil until first capture start ensures it
	CADir     string
	DiagDir   string
	FFmpeg    *ffmpeg.Tool
	// SysProxyBackup is where the pre-capture system proxy state is saved.
	// Empty derives "<dataDir>/sysproxy-backup.json" from CADir's parent.
	SysProxyBackup string
	// DefaultSaveDir is used when a download request omits save_dir.
	DefaultSaveDir string
	// UpdateRepo is the default GitHub owner/repo for update checks.
	UpdateRepo string
	// FFmpegManifestURL is the FFmpeg update-check manifest source
	// (WCD_FFMPEG_MANIFEST). Empty uses ffmpeg.DefaultManifestURL (this
	// project's GitHub Release components manifest); a failed check is
	// reported as unknown, never as "up to date".
	FFmpegManifestURL string
	// OnShutdown is invoked (async) after a successful POST /api/shutdown.
	OnShutdown func()
	// ProxyPort is the default capture proxy port (0 = random) when a start
	// request does not specify one.
	ProxyPort int
	// MaxInflight caps concurrent API handlers (0 = 64; health exempt).
	// Excess requests fail fast with 503 CONCURRENCY_LIMIT instead of
	// piling up behind slow OS operations (trust install, update check).
	MaxInflight int

	// Injectable OS operations (tests); nil uses the real implementations.
	installTrustFn   func(*cert.CA) error
	removeTrustFn    func(*cert.CA) error
	setSysProxyFn    func(addr, backupPath string) error
	restoreSysProxyF func(backupPath string) error
	ensureCAFn       func(dir string) (*cert.CA, error)

	mu             sync.Mutex
	systemProxySet bool  // we pointed the OS proxy at our proxy this session
	certTrusted    *bool // nil = not established this session; detect may know
	caRemoved      bool
	managers       map[string]*download.Manager // by cleaned save dir
	managerOrder   []string
	taskMeta       map[string]*taskMeta // by API task id
	taskMetaOrder  []string             // insertion order, for cap eviction
	ffmpegVerCache string
	inflight       *safehttp.Limiter
}

const (
	maxTaskMeta = 512 // cap: oldest meta evicted beyond this
	maxManagers = 32  // cap: idle non-default managers evicted beyond this
)

type taskMeta struct {
	createdAt      time.Time
	saveDir        string
	dirs           download.Dirs
	quality        string // requested
	qualityApplied string
	totalBytes     int64
	lastProgress   float64
	lastAt         time.Time
	speedBps       float64
	ratePerSec     float64
}

// HTTPServer builds the loopback server with timeouts so a stuck client
// cannot hold connections forever.
func (s *Server) HTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      35 * time.Minute, // update download is synchronous (segmented+resume); UI timeout 10m
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.wrap(http.MethodGet, s.handleHealth))
	mux.HandleFunc("/api/detect", s.wrap(http.MethodGet, s.handleDetect))
	mux.HandleFunc("/api/captures", s.wrap(http.MethodGet, s.handleCaptures))
	mux.HandleFunc("/api/tasks", s.wrap(http.MethodGet, s.handleTasks))
	mux.HandleFunc("/api/tasks/", s.handleTaskAction)       // POST pause|resume|cancel|retry, DELETE record
	mux.HandleFunc("/api/captures/", s.handleCaptureAction) // DELETE record
	mux.HandleFunc("/api/download", s.wrap(http.MethodPost, s.handleDownload))
	mux.HandleFunc("/api/proxy/start", s.wrap(http.MethodPost, s.handleProxyStart))
	mux.HandleFunc("/api/proxy/stop", s.wrap(http.MethodPost, s.handleProxyStop))
	mux.HandleFunc("/api/diag", s.wrap(http.MethodPost, s.handleDiag))
	mux.HandleFunc("/api/cert/uninstall", s.wrap(http.MethodPost, s.handleCertUninstall))
	mux.HandleFunc("/api/update/check", s.wrap(http.MethodGet, s.handleUpdateCheck))
	mux.HandleFunc("/api/update/download", s.wrap(http.MethodPost, s.handleUpdateDownload))
	mux.HandleFunc("/api/update/install", s.wrap(http.MethodPost, s.handleUpdateInstall))
	mux.HandleFunc("/api/repair/compat", s.wrap(http.MethodPost, s.handleRepairCompat))
	mux.HandleFunc("/api/repair/restore", s.wrap(http.MethodPost, s.handleRepairRestore))
	mux.HandleFunc("/api/shutdown", s.wrap(http.MethodPost, s.handleShutdown))
	return mux
}

// isLoopbackHost reports whether a Host header names this machine:
// localhost or a loopback IP, with or without a port. Anything else
// (including empty and DNS names that merely resolve here) is rejected —
// this is the DNS-rebinding guard for the loopback API.
func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Error codes are the stable machine-readable half of the API contract
// (docs/LOCAL_API_CONTRACT.md). Every response carries the unified
// envelope {ok, code, message, data, request_id} AND the legacy fields
// Qt already parses (ok/error/message/version + payload at top level),
// so old and new clients read the same response. Codes never change
// meaning; new failures get new codes, never recycled ones.
const (
	CodeOK                = "OK"
	CodeInvalidArgument   = "INVALID_ARGUMENT"
	CodeUnauthorized      = "UNAUTHORIZED"
	CodeForbiddenHost     = "FORBIDDEN_HOST"
	CodeForbiddenOrigin   = "FORBIDDEN_ORIGIN"
	CodeCoreNotConfigured = "CORE_NOT_CONFIGURED"
	CodeNotFound          = "NOT_FOUND"
	CodeMethodNotAllowed  = "METHOD_NOT_ALLOWED"
	CodeUnsupportedMedia  = "UNSUPPORTED_MEDIA_TYPE"
	CodeStateError        = "STATE_ERROR"
	CodeUpstreamError     = "UPSTREAM_ERROR"
	CodeConcurrencyLimit  = "CONCURRENCY_LIMIT"
	CodeInternal          = "INTERNAL"
)

func codeForStatus(status int) string {
	switch status {
	case http.StatusOK:
		return CodeOK
	case http.StatusBadRequest:
		return CodeInvalidArgument
	case http.StatusUnauthorized:
		return CodeUnauthorized
	case http.StatusForbidden:
		return CodeForbiddenHost
	case http.StatusNotFound:
		return CodeNotFound
	case http.StatusMethodNotAllowed:
		return CodeMethodNotAllowed
	case http.StatusUnsupportedMediaType:
		return CodeUnsupportedMedia
	case http.StatusBadGateway:
		return CodeUpstreamError
	case http.StatusServiceUnavailable:
		return CodeConcurrencyLimit
	default:
		return CodeInternal
	}
}

func newRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("req-%d", time.Now().UnixNano())
	}
	return "req-" + hex.EncodeToString(b)
}

// envelopeWriter buffers one JSON response so wrap can dual-write the
// unified envelope around whatever legacy shape the handler produced
// (map or struct) without changing any legacy field. Responses are
// small control-plane JSON; nothing streams through this API.
type envelopeWriter struct {
	http.ResponseWriter
	status    int
	body      bytes.Buffer
	requestID string
}

func (e *envelopeWriter) WriteHeader(status int) {
	if e.status == 0 {
		e.status = status
	}
}

func (e *envelopeWriter) Write(b []byte) (int, error) {
	if e.status == 0 {
		e.status = http.StatusOK
	}
	return e.body.Write(b)
}

// flush merges the envelope into the buffered JSON object and writes
// the real response. Non-object bodies pass through untouched.
func (e *envelopeWriter) flush() {
	status := e.status
	if status == 0 {
		status = http.StatusOK
	}
	code := e.Header().Get("X-Wcd-Error-Code")
	e.Header().Del("X-Wcd-Error-Code")
	e.Header().Set("X-Request-Id", e.requestID)
	raw := e.body.Bytes()
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		e.ResponseWriter.WriteHeader(status)
		e.ResponseWriter.Write(raw)
		return
	}
	ok, hasOK := obj["ok"].(bool)
	if !hasOK {
		ok = status < 400
		obj["ok"] = ok
	}
	if code == "" {
		if ok {
			code = CodeOK
		} else {
			code = codeForStatus(status)
		}
	}
	obj["code"] = code
	if _, exists := obj["message"]; !exists {
		if msg, isStr := obj["error"].(string); isStr {
			obj["message"] = msg
		} else {
			obj["message"] = ""
		}
	}
	if _, exists := obj["data"]; !exists {
		data := make(map[string]any, len(obj))
		for k, v := range obj {
			switch k {
			case "ok", "code", "message", "request_id":
			default:
				data[k] = v
			}
		}
		obj["data"] = data
	}
	obj["request_id"] = e.requestID
	out, err := json.Marshal(obj)
	if err != nil {
		e.ResponseWriter.WriteHeader(status)
		e.ResponseWriter.Write(raw)
		return
	}
	e.Header().Set("Content-Type", "application/json; charset=utf-8")
	e.ResponseWriter.WriteHeader(status)
	e.ResponseWriter.Write(append(out, '\n'))
}

// originAllowed enforces the browser-origin guard. The Qt client is a
// native process and sends no Origin; browsers always send one on
// writes. So: any Origin on a non-GET request is refused outright
// (a web page must never drive capture/download/shutdown, token or
// not), cross-site fetches are refused for every method, and GETs
// tolerate only a loopback Origin (local tooling) or none.
func originAllowed(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	if r.Method != http.MethodGet {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return isLoopbackHost(u.Host)
}

func (s *Server) limiter() *safehttp.Limiter {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight == nil {
		n := s.MaxInflight
		if n <= 0 {
			n = 64
		}
		s.inflight = safehttp.NewLimiter(n)
	}
	return s.inflight
}

// wrap enforces loopback Host, the browser-origin guard, the per-run
// token (constant-time), the HTTP method and the inflight cap, and
// dual-writes the unified envelope. Fail-closed: a server built
// without a token serves nobody (403) instead of everybody.
func (s *Server) wrap(method string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ew := &envelopeWriter{ResponseWriter: w, requestID: newRequestID()}
		defer ew.flush()
		if !isLoopbackHost(r.Host) {
			writeErrorCode(ew, http.StatusForbidden, CodeForbiddenHost, "forbidden host")
			return
		}
		if !originAllowed(r) {
			writeErrorCode(ew, http.StatusForbidden, CodeForbiddenOrigin, "forbidden origin")
			return
		}
		if s.Token == "" {
			writeErrorCode(ew, http.StatusForbidden, CodeCoreNotConfigured, "core token not configured")
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(s.Token)) != 1 {
			writeErrorCode(ew, http.StatusUnauthorized, CodeUnauthorized, "unauthorized")
			return
		}
		if r.Method != method {
			ew.Header().Set("Allow", method)
			writeErrorCode(ew, http.StatusMethodNotAllowed, CodeMethodNotAllowed, "method not allowed, use "+method)
			return
		}
		if r.URL.Path != "/api/health" {
			release, ok := s.limiter().TryAcquire()
			if !ok {
				ew.Header().Set("Retry-After", "1")
				writeErrorCode(ew, http.StatusServiceUnavailable, CodeConcurrencyLimit,
					"核心忙：并发请求已达上限，请稍后重试")
				return
			}
			defer release()
		}
		h(ew, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// writeError keeps the legacy {ok:false,error,version} shape; the
// envelope (code/message/data/request_id) is merged by wrap.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeErrorCode(w, status, codeForStatus(status), msg)
}

func writeErrorCode(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("X-Wcd-Error-Code", code)
	writeJSON(w, status, map[string]any{"ok": false, "error": msg, "version": Version})
}

// decodeBody reads a size-capped JSON body; empty body decodes as zero value
// when allowEmpty. Unknown fields are rejected so UI/core drift is loud.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) bool {
	if r.ContentLength == 0 && allowEmpty {
		return true
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type 必须是 application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "请求体不合法: "+err.Error())
		return false
	}
	return true
}

func (s *Server) backupPath() string {
	if s.SysProxyBackup != "" {
		return s.SysProxyBackup
	}
	if s.CADir != "" {
		return filepath.Join(filepath.Dir(s.CADir), "sysproxy-backup.json")
	}
	return filepath.Join(os.TempDir(), "wcd-sysproxy-backup.json")
}

func (s *Server) ffmpegVersion(ctx context.Context) string {
	s.mu.Lock()
	cached := s.ffmpegVerCache
	s.mu.Unlock()
	if cached != "" {
		return cached
	}
	if s.FFmpeg == nil || !s.FFmpeg.Available() {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	v, err := s.FFmpeg.Version(ctx)
	if err != nil {
		return ""
	}
	s.mu.Lock()
	s.ffmpegVerCache = v
	s.mu.Unlock()
	return v
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": Version, "build": BuildID, "api": 1,
		"ffmpeg_ok":      s.FFmpeg != nil && s.FFmpeg.Available(),
		"ffmpeg_version": s.ffmpegVersion(r.Context()),
		"proxy_running":  s.proxyAddr() != "",
		"proxy_addr":     s.proxyAddr(),
	})
}

func (s *Server) proxyAddr() string {
	if s.Proxy == nil {
		return ""
	}
	return s.Proxy.Addr()
}

// stateSnapshot is the unified capture/cert state returned by start/stop/
// uninstall/detect so the UI lights never guess.
func (s *Server) stateSnapshot() map[string]any {
	s.mu.Lock()
	sysSet := s.systemProxySet
	trusted := s.certTrusted
	s.mu.Unlock()
	addr := s.proxyAddr()
	caExists := false
	if s.CADir != "" {
		if _, err := os.Stat(filepath.Join(s.CADir, "ca.crt")); err == nil {
			caExists = true
		}
	}
	st := map[string]any{
		"proxy_running":    addr != "",
		"proxy_addr":       addr,
		"system_proxy_set": sysSet,
		"ca_exists":        caExists,
		"capturing":        addr != "" && sysSet && trusted != nil && *trusted,
	}
	if trusted != nil {
		st["cert_trusted"] = *trusted
		st["cert_trust_known"] = true
	} else {
		st["cert_trust_known"] = false
	}
	// Transaction phase so the UI can show "上次异常残留，待恢复"
	// instead of guessing from proxy_running alone.
	if tx, residue, err := proxy.Residue(s.backupPath()); err != nil {
		st["runtime_phase"] = string(proxy.PhaseFailedManual)
		st["runtime_residue"] = true
		st["runtime_error"] = err.Error()
	} else {
		st["runtime_phase"] = string(tx.Phase)
		// A legacy backup during our own active capture is not residue.
		st["runtime_residue"] = residue && !(sysSet && tx.Phase == proxy.PhaseClean)
	}
	return st
}

func (s *Server) handleDetect(w http.ResponseWriter, r *http.Request) {
	rep := detect.Run(s.CADir, s.FFmpeg)
	if rep.FFmpegVersion == "" {
		rep.FFmpegVersion = s.ffmpegVersion(r.Context())
	}
	s.mu.Lock()
	sysSet := s.systemProxySet
	trusted := s.certTrusted
	s.mu.Unlock()
	rep.ProxyAddr = s.proxyAddr()
	rep.ProxyRunning = rep.ProxyAddr != ""
	rep.SystemProxySet = sysSet
	if s.Proxy != nil {
		rep.CaptureHits, rep.LastCaptureAt = s.Proxy.Stats()
	}
	// Session state wins over the store query: we know what we just did.
	if trusted != nil {
		rep.CertTrusted = trusted
		rep.CertTrustKnown = true
	}
	rep.Capturing = rep.ProxyRunning && rep.SystemProxySet &&
		rep.CertTrusted != nil && *rep.CertTrusted
	writeJSON(w, http.StatusOK, rep)
}

// ---- capture start/stop/uninstall: real OS wiring, honest failures ----

func (s *Server) ensureCA() (*cert.CA, error) {
	s.mu.Lock()
	ca, removed := s.CA, s.caRemoved
	s.mu.Unlock()
	if ca != nil && !removed {
		if _, err := os.Stat(ca.CertPath()); err == nil {
			return ca, nil
		}
	}
	fn := s.ensureCAFn
	if fn == nil {
		fn = cert.EnsureCA
	}
	ca, err := fn(s.CADir)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.CA = ca
	s.caRemoved = false
	s.certTrusted = nil // a (re)generated CA is not trusted until installed
	s.mu.Unlock()
	if s.Proxy != nil && s.Proxy.Addr() == "" {
		s.Proxy.CA = ca // only swap while stopped; MITM reads it per connection
	}
	return ca, nil
}

func (s *Server) installTrust(ca *cert.CA) error {
	if s.installTrustFn != nil {
		return s.installTrustFn(ca)
	}
	return ca.InstallTrust()
}

// removeTrust removes the trust entry identified by the on-disk ca.crt
// fingerprint (ca may be nil when this session never loaded it, as long
// as the file exists). ErrTrustUnsupported (no automatic trust on this
// OS) is not a failure. When no ca.crt exists there is no fingerprint:
// success only if the store provably has no leftover entry; a leftover
// same-name entry is reported for manual deletion, never deleted by name.
func (s *Server) removeTrust(ca *cert.CA) error {
	if s.removeTrustFn != nil {
		return s.removeTrustFn(ca)
	}
	caPath := filepath.Join(s.CADir, "ca.crt")
	if _, err := os.Stat(caPath); err == nil {
		if err := cert.RemoveTrustByCertFile(caPath); err != nil &&
			!errors.Is(err, cert.ErrTrustUnsupported) {
			return err
		}
		return nil
	}
	present, known, detail := detect.TrustPresentIn(s.CADir)
	switch {
	case known && !present:
		return nil
	case known && present:
		return fmt.Errorf("本地 ca.crt 已不存在，无法按指纹删除残留信任：%s", detail)
	default:
		// Unknown on an OS with automatic trust would be a guess; on
		// unsupported OSes nothing was auto-installed.
		if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
			return nil
		}
		return fmt.Errorf("无法确认证书信任状态：%s", detail)
	}
}

func (s *Server) setSystemProxy(addr string) error {
	if s.setSysProxyFn != nil {
		return s.setSysProxyFn(addr, s.backupPath())
	}
	_, err := proxy.SetSystemProxy(addr, s.backupPath())
	return err
}

func (s *Server) restoreSystemProxy() error {
	if s.restoreSysProxyF != nil {
		return s.restoreSysProxyF(s.backupPath())
	}
	return proxy.RestoreSystemProxy(s.backupPath())
}

type proxyStartBody struct {
	Port           int   `json:"port"`
	InstallTrust   *bool `json:"install_trust"`    // default true
	SetSystemProxy *bool `json:"set_system_proxy"` // default true
}

func (s *Server) handleProxyStart(w http.ResponseWriter, r *http.Request) {
	var body proxyStartBody
	if !decodeBody(w, r, &body, true) {
		return
	}
	if body.Port < 0 || body.Port > 65535 {
		writeError(w, http.StatusBadRequest, "port 超出范围")
		return
	}
	wantTrust := body.InstallTrust == nil || *body.InstallTrust
	wantSysProxy := body.SetSystemProxy == nil || *body.SetSystemProxy
	if s.Proxy == nil {
		writeError(w, http.StatusInternalServerError, "核心未配置捕获代理")
		return
	}
	ca, err := s.ensureCA()
	if err != nil {
		s.writeStateError(w, "生成本地 CA 失败: "+err.Error())
		return
	}
	if s.Proxy.Addr() == "" {
		if s.Proxy.CA == nil {
			s.Proxy.CA = ca
		}
		port := body.Port
		if port == 0 {
			port = s.ProxyPort
		}
		if err := s.Proxy.Start(port); err != nil {
			s.writeStateError(w, "启动捕获代理失败: "+err.Error())
			return
		}
	}
	addr := s.Proxy.Addr()
	if wantTrust {
		s.mu.Lock()
		already := s.certTrusted != nil && *s.certTrusted
		s.mu.Unlock()
		if !already {
			if err := s.installTrust(ca); err != nil {
				f := false
				s.mu.Lock()
				s.certTrusted = &f
				s.mu.Unlock()
				s.writeStateError(w, fmt.Sprintf(
					"证书信任安装失败，未设置系统代理（代理地址 %s，证书 %s，可手动信任后重试）: %v",
					addr, ca.CertPath(), err))
				return
			}
			t := true
			s.mu.Lock()
			s.certTrusted = &t
			s.mu.Unlock()
			if fp, ferr := cert.FingerprintOfCertFile(ca.CertPath()); ferr == nil {
				proxy.MarkRuntimeCert(s.backupPath(), fp, true)
			}
		}
	}
	if wantSysProxy {
		s.mu.Lock()
		already := s.systemProxySet
		s.mu.Unlock()
		if !already {
			if err := s.setSystemProxy(addr); err != nil {
				s.writeStateError(w, fmt.Sprintf(
					"系统代理设置失败，请手动把系统代理设为 %s 后再播放视频: %v", addr, err))
				return
			}
			s.mu.Lock()
			s.systemProxySet = true
			s.mu.Unlock()
		}
	}
	if wantTrust {
		// Record the trust mutation inside the now-ACTIVE transaction
		// so repair --restore-all knows everything capture changed.
		if fp, ferr := cert.FingerprintOfCertFile(ca.CertPath()); ferr == nil {
			proxy.MarkRuntimeCert(s.backupPath(), fp, true)
		}
	}
	st := s.stateSnapshot()
	st["ok"] = true
	st["version"] = Version
	st["message"] = fmt.Sprintf("已开始捕获：系统代理指向 %s，证书已信任。请在微信里打开视频号播放。", addr)
	if !wantSysProxy || !wantTrust {
		st["message"] = fmt.Sprintf("代理已启动（%s），但按请求未%s；捕获可能不完整。",
			addr, map[bool]string{true: "设置系统代理", false: "安装证书信任"}[!wantSysProxy])
	}
	writeJSON(w, http.StatusOK, st)
}

// restoreAndStop restores the system proxy (when we set it, or a backup from
// a previous crashed session exists) and only then stops the proxy listener.
// If restore fails the proxy keeps running so the machine stays online.
func (s *Server) restoreAndStop() error {
	s.mu.Lock()
	sysSet := s.systemProxySet
	s.mu.Unlock()
	_, backupErr := os.Stat(s.backupPath())
	_, residue, _ := proxy.Residue(s.backupPath())
	if sysSet || backupErr == nil || residue {
		if err := s.restoreSystemProxy(); err != nil {
			return fmt.Errorf("还原系统代理失败（代理保持运行以免断网，请重试或手动还原）: %w", err)
		}
		os.Remove(s.backupPath())
		s.mu.Lock()
		s.systemProxySet = false
		s.mu.Unlock()
	}
	if s.Proxy != nil {
		if err := s.Proxy.Stop(); err != nil {
			return fmt.Errorf("停止捕获代理失败: %w", err)
		}
	}
	return nil
}

// RestoreAndStop is exported for core shutdown paths (signal/stdin EOF).
func (s *Server) RestoreAndStop() error { return s.restoreAndStop() }

func (s *Server) handleProxyStop(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decodeBody(w, r, &body, true) {
		return
	}
	if err := s.restoreAndStop(); err != nil {
		s.writeStateError(w, err.Error())
		return
	}
	st := s.stateSnapshot()
	st["ok"] = true
	st["version"] = Version
	st["message"] = "已停止捕获，系统代理已还原。"
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleCertUninstall(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decodeBody(w, r, &body, true) {
		return
	}
	// Network first: never remove trust while traffic still routes via us.
	if err := s.restoreAndStop(); err != nil {
		s.writeStateError(w, "卸载前还原网络失败，未卸载证书: "+err.Error())
		return
	}
	var errs []string
	caPath := filepath.Join(s.CADir, "ca.crt")
	_, statErr := os.Stat(caPath)
	s.mu.Lock()
	ca := s.CA
	s.mu.Unlock()
	// Trust first, by on-disk fingerprint, whether or not this session
	// loaded the CA (no EnsureCA: uninstalling must not generate a fresh
	// CA). Files are deleted only after trust removal succeeds, so a
	// failure keeps ca.crt and the fingerprint for a retry.
	if err := s.removeTrust(ca); err != nil {
		errs = append(errs, "移除系统信任失败（本地 CA 文件保留，可重试）: "+err.Error())
	} else if statErr == nil || ca != nil {
		for _, name := range []string{"ca.crt", "ca.key"} {
			if err := os.Remove(filepath.Join(s.CADir, name)); err != nil && !os.IsNotExist(err) {
				errs = append(errs, "删除本地 CA 文件失败: "+err.Error())
			}
		}
	}
	if len(errs) > 0 {
		s.writeStateError(w, strings.Join(errs, "；"))
		return
	}
	f := false
	s.mu.Lock()
	s.certTrusted = &f
	s.caRemoved = true
	s.mu.Unlock()
	st := s.stateSnapshot()
	st["ok"] = true
	st["version"] = Version
	st["message"] = "证书已卸载，系统代理已还原。"
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decodeBody(w, r, &body, true) {
		return
	}
	if err := s.restoreAndStop(); err != nil {
		s.writeStateError(w, "退出前还原网络失败，核心保持运行: "+err.Error())
		return
	}
	st := s.stateSnapshot()
	st["ok"] = true
	st["message"] = "系统代理已还原，核心即将退出。"
	writeJSON(w, http.StatusOK, st)
	if s.OnShutdown != nil {
		go func() {
			time.Sleep(50 * time.Millisecond) // let the response flush
			s.OnShutdown()
		}()
	}
}

// writeStateError returns 500 with ok:false plus the partial state, so the
// UI can show exactly what did and did not happen.
func (s *Server) writeStateError(w http.ResponseWriter, msg string) {
	st := s.stateSnapshot()
	st["ok"] = false
	st["error"] = msg
	st["version"] = Version
	w.Header().Set("X-Wcd-Error-Code", CodeStateError)
	writeJSON(w, http.StatusInternalServerError, st)
}

// ---- captures / tasks views ----

type specView struct {
	Width    int    `json:"width,omitempty"`
	Height   int    `json:"height,omitempty"`
	Bitrate  int    `json:"bitrate,omitempty"`
	SpecID   string `json:"spec_id,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
	Label    string `json:"label"`
}

type captureView struct {
	ID                string     `json:"id"`
	Title             string     `json:"title"`
	Author            string     `json:"author,omitempty"`
	CoverURL          string     `json:"cover_url,omitempty"`
	HasKey            bool       `json:"has_key"`
	Specs             []specView `json:"specs,omitempty"`
	QualityLabel      string     `json:"quality_label"` // best spec, "" if unknown
	SizeBytes         int64      `json:"size_bytes"`    // best-known size, 0 if unknown
	DurationSec       float64    `json:"duration_sec"`  // estimated from size/bitrate, 0 if unknown
	DurationEstimated bool       `json:"duration_estimated"`
	SourceHost        string     `json:"source_host,omitempty"`
	CapturedAt        time.Time  `json:"captured_at"`
}

// specDim is the "p" number of a spec: the short side (720x1280 portrait is
// 720p). Falls back to whichever side is known.
func specDim(sp capture.Spec) int {
	switch {
	case sp.Width > 0 && sp.Height > 0:
		return min(sp.Width, sp.Height)
	case sp.Height > 0:
		return sp.Height
	default:
		return sp.Width
	}
}

func specLabel(sp capture.Spec) string {
	if sp.Width > 0 && sp.Height > 0 {
		return fmt.Sprintf("%dp (%dx%d)", specDim(sp), sp.Width, sp.Height)
	}
	if d := specDim(sp); d > 0 {
		return fmt.Sprintf("%dp", d)
	}
	if sp.SpecID != "" {
		return sp.SpecID
	}
	return ""
}

func bestSpec(specs []capture.Spec) (capture.Spec, bool) {
	var best capture.Spec
	found := false
	for _, sp := range specs {
		if !found || specDim(sp) > specDim(best) ||
			(specDim(sp) == specDim(best) && sp.Bitrate > best.Bitrate) {
			best, found = sp, true
		}
	}
	return best, found
}

func toCaptureView(it capture.Item) captureView {
	v := captureView{
		ID: it.ID, Title: it.Title, Author: it.Author, CoverURL: it.CoverURL,
		HasKey: it.HasKey, SourceHost: it.SourceHost, CapturedAt: it.CapturedAt,
		SizeBytes: it.FileSize,
	}
	for _, sp := range it.Specs {
		v.Specs = append(v.Specs, specView{
			Width: sp.Width, Height: sp.Height, Bitrate: sp.Bitrate,
			SpecID: sp.SpecID, FileSize: sp.FileSize, Label: specLabel(sp),
		})
	}
	if best, ok := bestSpec(it.Specs); ok {
		v.QualityLabel = specLabel(best)
		if v.SizeBytes == 0 {
			v.SizeBytes = best.FileSize
		}
		// No duration field exists in captured payloads; estimate honestly
		// from size and bitrate and flag it as an estimate.
		size := best.FileSize
		if size == 0 {
			size = it.FileSize
		}
		if size > 0 && best.Bitrate > 0 {
			v.DurationSec = float64(size) * 8 / float64(best.Bitrate)
			v.DurationEstimated = true
		}
	}
	return v
}

func (s *Server) handleCaptures(w http.ResponseWriter, r *http.Request) {
	var items []capture.Item
	if s.Store != nil {
		items = s.Store.List()
	}
	views := make([]captureView, 0, len(items))
	for _, it := range items {
		views = append(views, toCaptureView(it))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": Version, "items": views, "captures": views,
	})
}

type taskView struct {
	ID              string    `json:"id"`
	Title           string    `json:"title"`
	Mode            string    `json:"mode"`
	Status          string    `json:"status"`
	Progress        float64   `json:"progress"`
	SpeedBps        float64   `json:"speed_bps"`        // 0 = unknown/not downloading
	ProgressPerSec  float64   `json:"progress_per_sec"` // fallback when size unknown
	Error           string    `json:"error,omitempty"`  // failure reason
	OutFiles        []string  `json:"out_files,omitempty"`
	OutputPath      string    `json:"output_path,omitempty"` // first artifact
	SaveDir         string    `json:"save_dir,omitempty"`
	VideoDir        string    `json:"video_dir,omitempty"`
	AudioDir        string    `json:"audio_dir,omitempty"`
	ImageDir        string    `json:"image_dir,omitempty"`
	Quality         string    `json:"quality,omitempty"`
	QualityApplied  string    `json:"quality_applied,omitempty"`
	Author          string    `json:"author,omitempty"`
	CoverURL        string    `json:"cover_url,omitempty"`
	DownloadedBytes int64     `json:"downloaded_bytes,omitempty"`
	TotalBytes      int64     `json:"total_bytes,omitempty"`
	Warning         string    `json:"warning,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// managerFor returns the (immutable-dir) manager for a save dir, creating it
// once. Downloads.Dir is never mutated, so concurrent requests with
// different save dirs cannot cross directories.
func (s *Server) managerFor(dir string) *download.Manager {
	return s.managerForDirs(download.Dirs{Video: dir, Audio: dir, Image: dir})
}

// managerForDirs keys managers by the full video/audio/image dir triple,
// so tasks with different per-kind paths never cross directories.
func (s *Server) managerForDirs(dirs download.Dirs) *download.Manager {
	dir := dirs.Video + "\x00" + dirs.Audio + "\x00" + dirs.Image
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.managers == nil {
		s.managers = map[string]*download.Manager{}
	}
	if s.Downloads != nil {
		dd := s.Downloads.ResolvedDirs()
		defKey := dd.Video + "\x00" + dd.Audio + "\x00" + dd.Image
		if _, ok := s.managers[defKey]; !ok {
			s.attachHistory(s.Downloads, defKey)
			s.managers[defKey] = s.Downloads
			s.managerOrder = append(s.managerOrder, defKey)
		}
	}
	if m, ok := s.managers[dir]; ok {
		return m
	}
	// Cap managers: evict oldest idle (all tasks terminal) non-default
	// managers. A manager with running tasks is never evicted; if none
	// is evictable the cap is exceeded rather than losing live tasks.
	for len(s.managers) >= maxManagers {
		evicted := false
		for i, d := range s.managerOrder {
			if s.Downloads != nil && s.managers[d] == s.Downloads {
				continue
			}
			idle := true
			for _, t := range s.managers[d].Tasks() {
				if t.Status != "done" && t.Status != "failed" {
					idle = false
					break
				}
			}
			if idle {
				delete(s.managers, d)
				s.managerOrder = append(s.managerOrder[:i], s.managerOrder[i+1:]...)
				evicted = true
				break
			}
		}
		if !evicted {
			break
		}
	}
	m := download.NewManagerDirs(dirs, s.FFmpeg)
	s.attachHistory(m, dir)
	s.managers[dir] = m
	s.managerOrder = append(s.managerOrder, dir)
	return m
}

// pruneTaskMetaLocked drops meta for tasks no manager lists anymore and
// enforces the cap (oldest first). Caller holds s.mu. live==nil means
// cap-only pruning (insert path, where the live set is not known).
func (s *Server) pruneTaskMetaLocked(live map[string]bool) {
	if live != nil {
		for id := range s.taskMeta {
			if !live[id] {
				delete(s.taskMeta, id)
			}
		}
		kept := s.taskMetaOrder[:0]
		for _, id := range s.taskMetaOrder {
			if _, ok := s.taskMeta[id]; ok {
				kept = append(kept, id)
			}
		}
		s.taskMetaOrder = kept
	}
	for len(s.taskMeta) > maxTaskMeta && len(s.taskMetaOrder) > 0 {
		oldest := s.taskMetaOrder[0]
		s.taskMetaOrder = s.taskMetaOrder[1:]
		delete(s.taskMeta, oldest)
	}
}

func (s *Server) allManagers() []struct {
	dir string
	mgr *download.Manager
} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.managers == nil {
		s.managers = map[string]*download.Manager{}
	}
	if s.Downloads != nil {
		dd := s.Downloads.ResolvedDirs()
		defKey := dd.Video + "\x00" + dd.Audio + "\x00" + dd.Image
		if _, ok := s.managers[defKey]; !ok {
			s.attachHistory(s.Downloads, defKey)
			s.managers[defKey] = s.Downloads
			s.managerOrder = append([]string{defKey}, s.managerOrder...)
		}
	}
	out := make([]struct {
		dir string
		mgr *download.Manager
	}, 0, len(s.managerOrder))
	for _, d := range s.managerOrder {
		out = append(out, struct {
			dir string
			mgr *download.Manager
		}{d, s.managers[d]})
	}
	return out
}

// taskViews aggregates every manager's tasks, enriching with API-side meta
// (save dir, quality, speed). Speed is derived from progress deltas between
// polls times the known total size; without a known size only the progress
// rate is reported, never an invented byte rate.
func (s *Server) taskViews() []taskView {
	now := time.Now()
	live := map[string]bool{}
	var views []taskView
	for mi, entry := range s.allManagers() {
		for _, t := range entry.mgr.Tasks() {
			id := t.ID
			if mi > 0 {
				id = fmt.Sprintf("%s@%d", t.ID, mi) // ids repeat across managers
			}
			live[id] = true
			v := taskView{
				ID: id, Title: t.Title, Mode: string(t.Mode), Status: t.Status,
				Progress: t.Progress, Error: t.Error, CreatedAt: t.CreatedAt,
				Author: t.Author, CoverURL: t.CoverURL,
				DownloadedBytes: t.DownloadedBytes, TotalBytes: t.TotalBytes,
				Warning:  t.Warning,
				SaveDir:  entry.mgr.ResolvedDirs().Video,
				VideoDir: entry.mgr.ResolvedDirs().Video,
				AudioDir: entry.mgr.ResolvedDirs().Audio,
				ImageDir: entry.mgr.ResolvedDirs().Image,
			}
			if len(t.OutFiles) > 0 {
				v.OutFiles = append([]string(nil), t.OutFiles...)
				v.OutputPath = t.OutFiles[0]
			}
			s.mu.Lock()
			if s.taskMeta == nil {
				s.taskMeta = map[string]*taskMeta{}
			}
			meta := s.taskMeta[id]
			if meta != nil {
				v.SaveDir = meta.saveDir
				v.VideoDir, v.AudioDir, v.ImageDir = meta.dirs.Video, meta.dirs.Audio, meta.dirs.Image
				v.Quality = meta.quality
				v.QualityApplied = meta.qualityApplied
				if t.Status == "downloading" {
					if !meta.lastAt.IsZero() {
						dt := now.Sub(meta.lastAt).Seconds()
						dp := t.Progress - meta.lastProgress
						if dt > 0.2 && dp >= 0 {
							rate := dp / dt
							meta.ratePerSec = 0.5*meta.ratePerSec + 0.5*rate
							if meta.totalBytes > 0 {
								meta.speedBps = 0.5*meta.speedBps + 0.5*rate*float64(meta.totalBytes)
							}
						}
					}
					meta.lastProgress = t.Progress
					meta.lastAt = now
					v.SpeedBps = meta.speedBps
					v.ProgressPerSec = meta.ratePerSec
				} else {
					meta.speedBps, meta.ratePerSec = 0, 0
					meta.lastProgress, meta.lastAt = t.Progress, now
				}
			}
			s.mu.Unlock()
			views = append(views, v)
		}
	}
	s.mu.Lock()
	s.pruneTaskMetaLocked(live) // meta for vanished tasks does not accumulate
	s.mu.Unlock()
	sort.SliceStable(views, func(i, j int) bool { return views[i].CreatedAt.Before(views[j].CreatedAt) })
	if views == nil {
		views = []taskView{}
	}
	return views
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	views := s.taskViews()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": Version, "items": views, "tasks": views,
	})
}

// ---- download: quality really selects a spec; save_dir validated ----

// saveDirEnvWhitelist is the only set of environment variables expanded
// in a save dir. Arbitrary $VAR/%VAR% expansion would let a request probe
// or create directories anywhere the process can reach (e.g. via a
// credential-bearing variable); these are the user-profile locations a
// download folder legitimately lives under.
var saveDirEnvWhitelist = map[string]bool{
	"HOME": true, "USERPROFILE": true, "APPDATA": true,
	"LOCALAPPDATA": true, "TEMP": true, "TMP": true,
}

// expandSaveDirVars expands ~ and whitelisted $VAR/${VAR}/%VAR%
// references. Any other variable reference is an error, not a silent
// empty expansion. Tradeoff: a user-chosen absolute path needs no
// expansion and is unaffected (D:\Downloads, /mnt/data/videos, ...);
// only variable-driven paths are constrained, plus the sensitive-dir
// rejection in ExpandSaveDir. UNC/device paths are rejected because
// probing them can leak SMB credentials / hang on network timeouts —
// a mapped drive letter is the supported way to save to a share.
func expandSaveDirVars(dir string) (string, error) {
	if dir == "~" || strings.HasPrefix(dir, "~/") || strings.HasPrefix(dir, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", fmt.Errorf("无法确定用户主目录，不能展开 ~")
		}
		dir = filepath.Join(home, dir[1:])
	} else if strings.HasPrefix(dir, "~") {
		return "", fmt.Errorf("不支持 ~user 形式的保存目录: %s", dir)
	}
	var out strings.Builder
	for i := 0; i < len(dir); {
		c := dir[i]
		if c == '%' {
			j := strings.IndexByte(dir[i+1:], '%')
			if j < 0 {
				return "", fmt.Errorf("保存目录含未闭合的 %%变量%%: %s", dir)
			}
			name := dir[i+1 : i+1+j]
			v, err := saveDirEnvValue(name)
			if err != nil {
				return "", err
			}
			out.WriteString(v)
			i += j + 2
			continue
		}
		if c == '$' {
			rest := dir[i+1:]
			var name string
			var consumed int
			if strings.HasPrefix(rest, "{") {
				j := strings.IndexByte(rest, '}')
				if j < 0 {
					return "", fmt.Errorf("保存目录含未闭合的 ${变量}: %s", dir)
				}
				name, consumed = rest[1:j], j+2
			} else {
				j := 0
				for j < len(rest) && (rest[j] == '_' ||
					rest[j] >= 'a' && rest[j] <= 'z' ||
					rest[j] >= 'A' && rest[j] <= 'Z' ||
					rest[j] >= '0' && rest[j] <= '9') {
					j++
				}
				if j == 0 {
					return "", fmt.Errorf("保存目录含非法 $ 引用: %s", dir)
				}
				name, consumed = rest[:j], j+1
			}
			v, err := saveDirEnvValue(name)
			if err != nil {
				return "", err
			}
			out.WriteString(v)
			i += consumed
			continue
		}
		out.WriteByte(c)
		i++
	}
	return out.String(), nil
}

func saveDirEnvValue(name string) (string, error) {
	if !saveDirEnvWhitelist[strings.ToUpper(name)] {
		return "", fmt.Errorf("保存目录只允许展开 ~ 与 %%USERPROFILE%%/$HOME 等用户目录变量，不允许 $%s", name)
	}
	v := os.Getenv(strings.ToUpper(name))
	if v == "" && strings.EqualFold(name, "HOME") {
		v, _ = os.UserHomeDir()
	}
	if v == "" {
		return "", fmt.Errorf("环境变量 %s 未设置，不能展开保存目录", name)
	}
	return v, nil
}

// isSensitiveSaveDir rejects OS/system locations and credential stores.
// It is applied to the cleaned path and to its symlink-resolved form, so
// a link into /etc or C:\Windows is caught too. Ordinary user locations
// (home subfolders, other drives, /mnt, /media, /Volumes) stay allowed.
func isSensitiveSaveDir(dir string) bool {
	// Normalize separators/case for prefix checks on both OS families.
	norm := strings.ToLower(strings.ReplaceAll(dir, `\`, "/"))
	norm = strings.TrimSuffix(norm, "/")
	if norm == "" || norm == "/" {
		return true
	}
	// Drive root (c:) or bare volume.
	if len(norm) == 2 && norm[1] == ':' {
		return true
	}
	for _, comp := range strings.Split(norm, "/") {
		switch comp {
		case ".ssh", ".gnupg", ".aws", ".wcd":
			return true // credential / CA-key stores, wherever they live
		}
	}
	unixPrefixes := []string{
		"/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev",
		"/root", "/system", "/library", "/private/etc", "/private/var/db",
	}
	for _, pre := range unixPrefixes {
		if norm == pre || strings.HasPrefix(norm, pre+"/") {
			return true
		}
	}
	// Windows system trees on any drive: c:/windows, d:/program files...
	if len(norm) > 3 && norm[1] == ':' && norm[2] == '/' {
		rest := norm[3:]
		for _, pre := range []string{
			"windows", "program files", "program files (x86)",
			"programdata", "system volume information", "recovery", "$recycle.bin",
			// Unix system trees at a drive root (C:\etc from $HOME/../../etc)
			// are equally sensitive; reject on every OS for consistency.
			"etc", "usr", "bin", "sbin", "boot", "proc", "sys", "dev", "root", "system",
		} {
			if rest == pre || strings.HasPrefix(rest, pre+"/") {
				return true
			}
		}
	}
	return false
}

// resolvedSaveDir resolves symlinks in the longest existing ancestor and
// rejoins the not-yet-created remainder, for the sensitive-dir check.
func resolvedSaveDir(dir string) string {
	rest := ""
	cur := dir
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			if rest == "" {
				return resolved
			}
			return filepath.Join(resolved, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return dir
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// ExpandSaveDir expands "~"/whitelisted user-dir variables, requires an
// absolute, non-sensitive path, creates it, and verifies it is a writable
// directory.
func ExpandSaveDir(raw string) (string, error) {
	dir := strings.TrimSpace(raw)
	if dir == "" {
		return "", fmt.Errorf("保存目录为空")
	}
	if strings.ContainsRune(dir, '\x00') {
		return "", fmt.Errorf("保存目录含非法字符")
	}
	if strings.HasPrefix(dir, `\\`) || strings.HasPrefix(dir, "//") {
		return "", fmt.Errorf("保存目录不支持 UNC/设备路径，请用映射盘符或本地绝对路径: %s", raw)
	}
	dir, err := expandSaveDirVars(dir)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("保存目录必须是绝对路径或以 ~/ 开头: %s", raw)
	}
	dir = filepath.Clean(dir)
	if isSensitiveSaveDir(dir) || isSensitiveSaveDir(resolvedSaveDir(dir)) {
		return "", fmt.Errorf("保存目录不能是系统/敏感目录: %s", dir)
	}
	if fi, err := os.Stat(dir); err == nil && !fi.IsDir() {
		return "", fmt.Errorf("保存目录已存在且不是文件夹: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建保存目录失败: %w", err)
	}
	// Re-check after creation (symlink swapped in meanwhile).
	if isSensitiveSaveDir(resolvedSaveDir(dir)) {
		return "", fmt.Errorf("保存目录不能是系统/敏感目录: %s", dir)
	}
	probe, err := os.CreateTemp(dir, ".wcd-write-test-*")
	if err != nil {
		return "", fmt.Errorf("保存目录不可写: %s (%v)", dir, err)
	}
	name := probe.Name()
	probe.Close()
	os.Remove(name)
	return dir, nil
}

// selectSpec picks the spec for a quality request: "best", "1080p"/"720"
// (closest short-side, ties to higher bitrate), or an exact spec_id.
// Returns applied label; ok=false means no spec could be applied and the
// original media URL must be used (reported honestly, not silently).
func selectSpec(item capture.Item, quality string) (capture.Spec, string, bool, error) {
	q := strings.ToLower(strings.TrimSpace(quality))
	if q == "" {
		q = "best"
	}
	if len(item.Specs) == 0 {
		if q == "best" || isQualityNumber(q) {
			return capture.Spec{}, "原始地址（无可选清晰度）", false, nil
		}
		return capture.Spec{}, "", false, fmt.Errorf("未知清晰度: %s", quality)
	}
	if q == "best" {
		best, _ := bestSpec(item.Specs)
		return best, specLabel(best), best.URL != "", nil
	}
	if isQualityNumber(q) {
		target, _ := strconv.Atoi(strings.TrimSuffix(q, "p"))
		var chosen capture.Spec
		bestScore := math.MaxInt
		for _, sp := range item.Specs {
			d := specDim(sp)
			if d == 0 {
				continue
			}
			score := abs(d-target)*100000 - sp.Bitrate/1000
			if score < bestScore {
				bestScore, chosen = score, sp
			}
		}
		if bestScore == math.MaxInt {
			return capture.Spec{}, "原始地址（清晰度信息不完整）", false, nil
		}
		return chosen, specLabel(chosen), chosen.URL != "", nil
	}
	for _, sp := range item.Specs {
		if sp.SpecID == quality {
			return sp, specLabel(sp), sp.URL != "", nil
		}
	}
	return capture.Spec{}, "", false, fmt.Errorf("未知清晰度: %s（可用 best/1080p/720p/480p/360p 或 spec_id）", quality)
}

func isQualityNumber(q string) bool {
	n, err := strconv.Atoi(strings.TrimSuffix(q, "p"))
	return err == nil && n > 0 && n <= 4320
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CaptureID string        `json:"capture_id"`
		Mode      download.Mode `json:"mode"`
		SaveDir   string        `json:"save_dir"`
		VideoDir  string        `json:"video_dir"`
		AudioDir  string        `json:"audio_dir"`
		ImageDir  string        `json:"image_dir"`
		Quality   string        `json:"quality"`
		// 0.1.5 task-centre options (all optional, old clients omit).
		NameTemplate  string `json:"name_template"`
		AudioFormat   string `json:"audio_format"`
		WriteMetadata bool   `json:"write_metadata"`
		Connections   int    `json:"connections"`
	}
	if !decodeBody(w, r, &body, false) {
		return
	}
	if s.Store == nil {
		writeError(w, http.StatusInternalServerError, "核心未配置捕获存储")
		return
	}
	item, ok := s.Store.Get(body.CaptureID)
	if !ok {
		writeError(w, http.StatusNotFound, "capture not found: "+body.CaptureID)
		return
	}
	if body.Mode == "" {
		body.Mode = download.ModeVideo
	}
	switch body.Mode {
	case download.ModeVideo, download.ModeAudio, download.ModeVideoAudio:
	default:
		writeError(w, http.StatusBadRequest, "mode 必须是 video/audio/video_audio")
		return
	}
	rawDir := strings.TrimSpace(body.SaveDir)
	if rawDir == "" {
		rawDir = s.DefaultSaveDir
	}
	if rawDir == "" && s.Downloads != nil {
		rawDir = s.Downloads.Dir
	}
	saveDir, err := ExpandSaveDir(rawDir)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Per-kind dirs: explicit video_dir/audio_dir/image_dir win, each
	// falls back to save_dir (legacy single-dir clients keep working).
	dirs := download.Dirs{Video: saveDir, Audio: saveDir, Image: saveDir}
	for _, f := range []struct {
		raw string
		dst *string
	}{{body.VideoDir, &dirs.Video}, {body.AudioDir, &dirs.Audio}, {body.ImageDir, &dirs.Image}} {
		if strings.TrimSpace(f.raw) == "" {
			continue
		}
		expanded, err := ExpandSaveDir(f.raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		*f.dst = expanded
	}
	spec, applied, specApplied, err := selectSpec(item, body.Quality)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	totalBytes := item.FileSize
	if specApplied {
		item.MediaURL = spec.URL
		if spec.FileSize > 0 {
			totalBytes = spec.FileSize
			item.FileSize = spec.FileSize
		}
		if applied == "" {
			applied = "所选清晰度"
		}
	} else if applied == "" {
		applied = "原始地址"
	}
	mgr := s.managerForDirs(dirs)
	// Manager index for the API task id must match taskViews ordering.
	mgrIndex := 0
	for i, e := range s.allManagers() {
		if e.mgr == mgr {
			mgrIndex = i
			break
		}
	}
	switch strings.ToLower(strings.TrimSpace(body.AudioFormat)) {
	case "", "m4a", "mp3", "wav", "flac":
	default:
		writeError(w, http.StatusBadRequest, "audio_format 必须是 m4a/mp3/wav/flac")
		return
	}
	if body.Connections < 0 || body.Connections > 16 {
		writeError(w, http.StatusBadRequest, "connections 必须在 0-16 之间")
		return
	}
	t := mgr.EnqueueWithOptions(context.Background(), item, body.Mode, download.Options{
		NameTemplate: body.NameTemplate, AudioFormat: body.AudioFormat,
		WriteMetadata: body.WriteMetadata, Connections: body.Connections,
		QualityLabel: applied,
	})
	apiID := t.ID // immutable after Enqueue; status fields are read via Tasks()
	if mgrIndex > 0 {
		apiID = fmt.Sprintf("%s@%d", t.ID, mgrIndex)
	}
	s.mu.Lock()
	if s.taskMeta == nil {
		s.taskMeta = map[string]*taskMeta{}
	}
	if _, exists := s.taskMeta[apiID]; !exists {
		s.taskMetaOrder = append(s.taskMetaOrder, apiID)
	}
	s.taskMeta[apiID] = &taskMeta{
		createdAt: time.Now(),
		saveDir:   saveDir, dirs: dirs, quality: body.Quality, qualityApplied: applied,
		totalBytes: totalBytes,
	}
	s.pruneTaskMetaLocked(nil)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": Version, "id": apiID, "task_id": apiID,
		"title": t.Title, "mode": string(body.Mode), "status": "queued",
		"save_dir": saveDir, "video_dir": dirs.Video, "audio_dir": dirs.Audio, "image_dir": dirs.Image,
		"quality": body.Quality, "quality_applied": applied,
	})
}

// ---- task centre actions (0.1.5) ----

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// attachHistory enables per-manager persistent task history. The file
// name is keyed by the dir triple so managers never share a history
// file (task ids repeat across managers). Caller may hold s.mu; the
// manager lock is independent and history load is local file IO.
func (s *Server) attachHistory(m *download.Manager, key string) {
	if m == nil || m.HistoryPath != "" {
		return
	}
	dd := s.dataDir()
	if dd == "" {
		return
	}
	sum := sha256Hex(key)
	_ = m.SetHistoryPath(filepath.Join(dd, "task-history-"+sum[:12]+".json"))
}

func taskExists(mgr *download.Manager, local string) bool {
	for _, t := range mgr.Tasks() {
		if t.ID == local {
			return true
		}
	}
	return false
}

// resolveTaskID maps an API task id ("t3" or "t3@2") to its manager
// and local id, matching taskViews ordering.
func (s *Server) resolveTaskID(apiID string) (*download.Manager, string, bool) {
	local := apiID
	idx := 0
	if at := strings.LastIndex(apiID, "@"); at > 0 {
		n, err := strconv.Atoi(apiID[at+1:])
		if err != nil || n < 0 {
			return nil, "", false
		}
		local, idx = apiID[:at], n
	}
	managers := s.allManagers()
	if idx >= len(managers) {
		return nil, "", false
	}
	return managers[idx].mgr, local, true
}

func (s *Server) handleTaskAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/tasks/")
	parts := strings.Split(rest, "/")
	// DELETE /api/tasks/{id}
	if r.Method == http.MethodDelete && len(parts) == 1 && parts[0] != "" {
		s.wrap(http.MethodDelete, func(w http.ResponseWriter, r *http.Request) {
			mgr, local, ok := s.resolveTaskID(parts[0])
			if !ok || !taskExists(mgr, local) {
				writeError(w, http.StatusNotFound, "任务不存在: "+parts[0])
				return
			}
			if err := mgr.Delete(local); err != nil {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": Version, "id": parts[0], "deleted": true})
		})(w, r)
		return
	}
	// POST /api/tasks/{id}/{pause|resume|cancel|retry}
	if r.Method == http.MethodPost && len(parts) == 2 {
		action := parts[1]
		s.wrap(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
			mgr, local, ok := s.resolveTaskID(parts[0])
			if !ok || !taskExists(mgr, local) {
				writeError(w, http.StatusNotFound, "任务不存在: "+parts[0])
				return
			}
			var err error
			switch action {
			case "pause":
				err = mgr.Pause(local)
			case "resume":
				err = mgr.Resume(local)
			case "cancel":
				err = mgr.Cancel(local)
			case "retry":
				err = mgr.Retry(local)
			default:
				writeError(w, http.StatusNotFound, "未知任务操作: "+action)
				return
			}
			if err != nil {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": Version, "id": parts[0], "action": action})
		})(w, r)
		return
	}
	writeError(w, http.StatusNotFound, "not found")
}

func (s *Server) handleCaptureAction(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/captures/")
	if r.Method != http.MethodDelete || id == "" || strings.Contains(id, "/") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	s.wrap(http.MethodDelete, func(w http.ResponseWriter, r *http.Request) {
		if s.Store == nil || !s.Store.Delete(id) {
			writeError(w, http.StatusNotFound, "capture not found: "+id)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": Version, "id": id, "deleted": true})
	})(w, r)
}

// ---- diag / update: real files, failures never reported as success ----

func (s *Server) buildDiagReport(r *http.Request) diag.Report {
	rep := detect.Run(s.CADir, s.FFmpeg)
	if rep.FFmpegVersion == "" {
		rep.FFmpegVersion = s.ffmpegVersion(r.Context())
	}
	st := s.stateSnapshot()
	rep.ProxyAddr, _ = st["proxy_addr"].(string)
	rep.ProxyRunning, _ = st["proxy_running"].(bool)
	rep.SystemProxySet, _ = st["system_proxy_set"].(bool)
	rep.Capturing, _ = st["capturing"].(bool)
	if s.Proxy != nil {
		rep.CaptureHits, rep.LastCaptureAt = s.Proxy.Stats()
	}
	s.mu.Lock()
	if s.certTrusted != nil {
		rep.CertTrusted = s.certTrusted
		rep.CertTrustKnown = true
	}
	s.mu.Unlock()

	out := diag.Report{AppVersion: Version, Env: rep}
	if s.Rules != nil {
		out.RulesVer = s.Rules.Version
	}
	if s.Store != nil {
		for _, it := range s.Store.List() {
			out.Captures = append(out.Captures, diag.CaptureSummary{
				Title: it.Title, Author: it.Author, SourceHost: it.SourceHost,
				HasKey: it.HasKey, Specs: len(it.Specs), CapturedAt: it.CapturedAt,
			})
		}
	}
	for _, v := range s.taskViews() {
		out.Tasks = append(out.Tasks, diag.TaskSummary{
			ID: v.ID, Title: v.Title, Mode: v.Mode, Status: v.Status,
			Progress: v.Progress, Error: v.Error, OutFiles: v.OutFiles,
			SaveDir: v.SaveDir, Quality: v.QualityApplied,
		})
	}
	out.Notes = []string{
		"诊断报告不含账号、Cookie、聊天内容、decodeKey 与完整媒体地址；主目录路径已折叠为 ~。",
	}
	if !rep.Capturing {
		out.Notes = append(out.Notes, "导出时未处于完整捕获状态（代理/系统代理/证书信任见 env 字段）。")
	}
	return out
}

func (s *Server) handleDiag(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decodeBody(w, r, &body, true) {
		return
	}
	report := s.buildDiagReport(r)
	path, err := diag.Export(s.DiagDir, report)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "导出诊断报告失败: "+err.Error())
		return
	}
	// Return the report itself too, so the UI can save a copy where the user
	// chooses; the core-side file above is the authoritative artifact.
	report.GeneratedAt = time.Now()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": Version, "path": path, "report": report,
	})
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	repo := strings.TrimSpace(r.URL.Query().Get("repo"))
	if repo == "" {
		repo = s.UpdateRepo
	}
	if repo == "" {
		repo = "kaylechou/wechat-channels-downloader"
	}
	if !update.ValidOwnerRepo(repo) {
		writeError(w, http.StatusBadRequest, "repo 必须是 owner/repo 形式")
		return
	}
	includePre := r.URL.Query().Get("prerelease") != "0" // beta included by default
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	rel, err := update.CheckGitHubChannel(ctx, repo, includePre)
	if err != nil {
		// A failed check is NOT "already latest": say so with a 502.
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok": false, "version": Version, "current": Version,
			"error": "检查更新失败: " + err.Error(),
		})
		return
	}
	assetName, _, _ := update.PickAppAsset(rel, runtime.GOOS, runtime.GOARCH)
	out := map[string]any{
		"ok": true, "version": Version, "current": Version, "latest": rel.Tag,
		"asset_name": assetName,
		"has_update": update.IsNewer(Version, rel.Tag), "notes": rel.Notes,
		"assets": rel.Assets, "html_url": rel.HTMLURL, "repo": repo,
		"ffmpeg_current_version": s.ffmpegVersion(r.Context()),
	}
	// FFmpeg update check against the configured manifest source, or
	// this project's release components manifest by default. This only
	// displays version state; installing stays behind the signed
	// manifest gate (ffmpeg.ApplyUpdate is not called from the API).
	info, ferr := ffmpeg.CheckUpdate(ctx, s.ffmpegManifestURL())
	if ferr != nil {
		out["ffmpeg_has_update"] = nil
		out["ffmpeg_error"] = "检查 FFmpeg 更新失败: " + ferr.Error()
	} else {
		out["ffmpeg_latest_version"] = info.Version
		cur := ffmpegVersionNumber(out["ffmpeg_current_version"].(string))
		out["ffmpeg_has_update"] = cur != "" && update.IsNewer(cur, info.Version)
		if cur == "" {
			out["ffmpeg_has_update"] = nil
			out["ffmpeg_error"] = "本机 FFmpeg 版本未知，无法比较"
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ffmpegManifestURL resolves the FFmpeg update-check source: the
// configured WCD_FFMPEG_MANIFEST override, else the default release
// components manifest.
func (s *Server) ffmpegManifestURL() string {
	if u := strings.TrimSpace(s.FFmpegManifestURL); u != "" {
		return u
	}
	return ffmpeg.DefaultManifestURL
}

// ffmpegVersionNumber extracts "7.1" from "ffmpeg version 7.1.1-..." banners.
func ffmpegVersionNumber(banner string) string {
	fields := strings.Fields(banner)
	for i, f := range fields {
		if f == "version" && i+1 < len(fields) {
			v := fields[i+1]
			if j := strings.Index(v, "-"); j > 0 {
				v = v[:j]
			}
			return v
		}
	}
	return ""
}
