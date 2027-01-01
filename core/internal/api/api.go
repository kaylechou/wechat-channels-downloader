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
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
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
	"wcd/internal/update"
)

// Version is the single version string for core and UI (CMake project
// version and QApplication version must match this).
const Version = "0.1.0"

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
	// FFmpegManifestURL, when set, enables FFmpeg update checks. Empty means
	// "not configured" and is reported as such, never as "up to date".
	FFmpegManifestURL string
	// OnShutdown is invoked (async) after a successful POST /api/shutdown.
	OnShutdown func()
	// ProxyPort is the default capture proxy port (0 = random) when a start
	// request does not specify one.
	ProxyPort int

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
	ffmpegVerCache string
}

type taskMeta struct {
	saveDir        string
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
		WriteTimeout:      90 * time.Second, // update check / trust install can be slow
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
	mux.HandleFunc("/api/download", s.wrap(http.MethodPost, s.handleDownload))
	mux.HandleFunc("/api/proxy/start", s.wrap(http.MethodPost, s.handleProxyStart))
	mux.HandleFunc("/api/proxy/stop", s.wrap(http.MethodPost, s.handleProxyStop))
	mux.HandleFunc("/api/diag", s.wrap(http.MethodPost, s.handleDiag))
	mux.HandleFunc("/api/cert/uninstall", s.wrap(http.MethodPost, s.handleCertUninstall))
	mux.HandleFunc("/api/update/check", s.wrap(http.MethodGet, s.handleUpdateCheck))
	mux.HandleFunc("/api/shutdown", s.wrap(http.MethodPost, s.handleShutdown))
	return mux
}

// wrap enforces the per-run token (constant-time) and the HTTP method.
func (s *Server) wrap(method string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(s.Token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeError(w, http.StatusMethodNotAllowed, "method not allowed, use "+method)
			return
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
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

func (s *Server) removeTrust(ca *cert.CA) error {
	if s.removeTrustFn != nil {
		return s.removeTrustFn(ca)
	}
	return ca.RemoveTrust()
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
	if sysSet || backupErr == nil {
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
	if ca == nil && statErr == nil {
		// Files exist but this session never loaded the CA: load (not
		// regenerate — EnsureCA loads existing material) to remove trust.
		var err error
		ca, err = s.ensureCA()
		if err != nil {
			errs = append(errs, "加载本地 CA 失败: "+err.Error())
		}
	}
	if ca != nil {
		if err := s.removeTrust(ca); err != nil {
			errs = append(errs, "移除系统信任失败: "+err.Error())
		}
		if err := ca.Remove(); err != nil {
			errs = append(errs, "删除本地 CA 文件失败: "+err.Error())
		}
	} else if statErr != nil {
		// No CA files: do NOT EnsureCA (that would generate a fresh CA just
		// to uninstall it). RemoveTrust operates by common name and needs no
		// CA material, so a zero CA still removes a leftover trust entry.
		if err := s.removeTrust(&cert.CA{}); err != nil {
			errs = append(errs, "移除系统信任失败: "+err.Error())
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
	ID             string    `json:"id"`
	Title          string    `json:"title"`
	Mode           string    `json:"mode"`
	Status         string    `json:"status"`
	Progress       float64   `json:"progress"`
	SpeedBps       float64   `json:"speed_bps"`        // 0 = unknown/not downloading
	ProgressPerSec float64   `json:"progress_per_sec"` // fallback when size unknown
	Error          string    `json:"error,omitempty"`  // failure reason
	OutFiles       []string  `json:"out_files,omitempty"`
	OutputPath     string    `json:"output_path,omitempty"` // first artifact
	SaveDir        string    `json:"save_dir,omitempty"`
	Quality        string    `json:"quality,omitempty"`
	QualityApplied string    `json:"quality_applied,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// managerFor returns the (immutable-dir) manager for a save dir, creating it
// once. Downloads.Dir is never mutated, so concurrent requests with
// different save dirs cannot cross directories.
func (s *Server) managerFor(dir string) *download.Manager {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.managers == nil {
		s.managers = map[string]*download.Manager{}
	}
	if s.Downloads != nil {
		if _, ok := s.managers[s.Downloads.Dir]; !ok {
			s.managers[s.Downloads.Dir] = s.Downloads
			s.managerOrder = append(s.managerOrder, s.Downloads.Dir)
		}
	}
	if m, ok := s.managers[dir]; ok {
		return m
	}
	m := download.NewManager(dir, s.FFmpeg)
	s.managers[dir] = m
	s.managerOrder = append(s.managerOrder, dir)
	return m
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
		if _, ok := s.managers[s.Downloads.Dir]; !ok {
			s.managers[s.Downloads.Dir] = s.Downloads
			s.managerOrder = append([]string{s.Downloads.Dir}, s.managerOrder...)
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
	var views []taskView
	for mi, entry := range s.allManagers() {
		for _, t := range entry.mgr.Tasks() {
			id := t.ID
			if mi > 0 {
				id = fmt.Sprintf("%s@%d", t.ID, mi) // ids repeat across managers
			}
			v := taskView{
				ID: id, Title: t.Title, Mode: string(t.Mode), Status: t.Status,
				Progress: t.Progress, Error: t.Error, CreatedAt: t.CreatedAt,
				SaveDir: entry.dir,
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

// ExpandSaveDir expands "~"/"~/" and environment variables, requires an
// absolute path, creates it, and verifies it is a writable directory.
func ExpandSaveDir(raw string) (string, error) {
	dir := strings.TrimSpace(raw)
	if dir == "" {
		return "", fmt.Errorf("保存目录为空")
	}
	if strings.ContainsRune(dir, '\x00') {
		return "", fmt.Errorf("保存目录含非法字符")
	}
	if dir == "~" || strings.HasPrefix(dir, "~/") || strings.HasPrefix(dir, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", fmt.Errorf("无法确定用户主目录，不能展开 ~")
		}
		dir = filepath.Join(home, dir[1:])
	}
	dir = os.ExpandEnv(dir)
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("保存目录必须是绝对路径或以 ~/ 开头: %s", raw)
	}
	dir = filepath.Clean(dir)
	if fi, err := os.Stat(dir); err == nil && !fi.IsDir() {
		return "", fmt.Errorf("保存目录已存在且不是文件夹: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建保存目录失败: %w", err)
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
		Quality   string        `json:"quality"`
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
	mgr := s.managerFor(saveDir)
	// Manager index for the API task id must match taskViews ordering.
	mgrIndex := 0
	for i, e := range s.allManagers() {
		if e.mgr == mgr {
			mgrIndex = i
			break
		}
	}
	t := mgr.Enqueue(context.Background(), item, body.Mode)
	apiID := t.ID // immutable after Enqueue; status fields are read via Tasks()
	if mgrIndex > 0 {
		apiID = fmt.Sprintf("%s@%d", t.ID, mgrIndex)
	}
	s.mu.Lock()
	if s.taskMeta == nil {
		s.taskMeta = map[string]*taskMeta{}
	}
	s.taskMeta[apiID] = &taskMeta{
		saveDir: saveDir, quality: body.Quality, qualityApplied: applied,
		totalBytes: totalBytes,
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": Version, "id": apiID, "task_id": apiID,
		"title": t.Title, "mode": string(body.Mode), "status": "queued",
		"save_dir": saveDir, "quality": body.Quality, "quality_applied": applied,
	})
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
	out := map[string]any{
		"ok": true, "version": Version, "current": Version, "latest": rel.Tag,
		"has_update": update.IsNewer(Version, rel.Tag), "notes": rel.Notes,
		"assets": rel.Assets, "html_url": rel.HTMLURL, "repo": repo,
		"ffmpeg_current_version": s.ffmpegVersion(r.Context()),
	}
	// FFmpeg update: only when a manifest source is configured. Otherwise
	// report unknown explicitly instead of implying it is current.
	if s.FFmpegManifestURL == "" {
		out["ffmpeg_has_update"] = nil
		out["ffmpeg_error"] = "未配置 FFmpeg 更新清单源（WCD_FFMPEG_MANIFEST），无法检查 FFmpeg 更新"
	} else {
		info, ferr := ffmpeg.CheckUpdate(ctx, s.FFmpegManifestURL)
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
	}
	writeJSON(w, http.StatusOK, out)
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
