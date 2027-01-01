package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// hostRewriteTransport routes by public test hostname so several
// httptest TLS servers can act as distinct mirrors. Same policy as
// rewriteTransport: URLs stay public https, only dialing is faked.
type hostRewriteTransport struct {
	targets map[string]*url.URL
	bases   map[string]http.RoundTripper
}

func (rt hostRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	target, ok := rt.targets[req.URL.Host]
	if !ok {
		return nil, fmt.Errorf("no test server for host %s", req.URL.Host)
	}
	clone := req.Clone(req.Context())
	clone.URL.Scheme = target.Scheme
	clone.URL.Host = target.Host
	clone.Host = target.Host
	return rt.bases[req.URL.Host].RoundTrip(clone)
}

func useMirrorTransports(t *testing.T, servers map[string]*httptest.Server) {
	t.Helper()
	rt := hostRewriteTransport{targets: map[string]*url.URL{}, bases: map[string]http.RoundTripper{}}
	for host, srv := range servers {
		target, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		rt.targets[host] = target
		rt.bases[host] = srv.Client().Transport
	}
	old := transportOverride
	transportOverride = rt
	t.Cleanup(func() { transportOverride = old })
}

// countingWriter counts body bytes actually served.
type countingWriter struct {
	http.ResponseWriter
	n *atomic.Int64
}

func (w countingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.n.Add(int64(n))
	return n, err
}

// rangeServer serves data with Range support (http.ServeContent),
// counting served bytes, Range requests and peak concurrency.
type rangeServer struct {
	data      []byte
	served    atomic.Int64
	rangeReqs atomic.Int64
	inflight  atomic.Int64
	peak      atomic.Int64
	delay     time.Duration
	// failFrom, when >= 0, makes Range requests starting at or after
	// this offset return 500 (a mirror that dies part-way).
	failFrom int64
	etag     string
}

func (s *rangeServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := s.inflight.Add(1)
		for {
			peak := s.peak.Load()
			if cur <= peak || s.peak.CompareAndSwap(peak, cur) {
				break
			}
		}
		defer s.inflight.Add(-1)
		if rng := r.Header.Get("Range"); rng != "" {
			s.rangeReqs.Add(1)
			if s.failFrom >= 0 {
				var start int64
				fmt.Sscanf(strings.TrimPrefix(rng, "bytes="), "%d-", &start)
				if start >= s.failFrom && start > 0 {
					http.Error(w, "mirror broken", http.StatusInternalServerError)
					return
				}
			}
		}
		if s.delay > 0 {
			time.Sleep(s.delay)
		}
		if s.etag != "" {
			w.Header().Set("ETag", s.etag)
		}
		http.ServeContent(countingWriter{w, &s.served}, r, "asset.bin",
			time.Unix(1700000000, 0), bytes.NewReader(s.data))
	})
}

func testData(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte((i*31 + i>>8) % 251)
	}
	return data
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// shrinkChunks makes segmented paths exercisable with small fixtures.
func shrinkChunks(t *testing.T, chunk int64, conns int) {
	t.Helper()
	oldChunk, oldConns := appChunkSize, appMaxConns
	appChunkSize, appMaxConns = chunk, conns
	t.Cleanup(func() { appChunkSize, appMaxConns = oldChunk, oldConns })
}

func TestPickAppAsset(t *testing.T) {
	rel := &Release{Tag: "v0.2.0", Assets: map[string]string{
		"WCD-Setup-0.2.0.exe":        "https://github.com/kaylechou/wechat-channels-downloader/releases/download/v0.2.0/WCD-Setup-0.2.0.exe",
		"WCD-portable-0.2.0.zip":     "https://example.com/WCD-portable-0.2.0.zip",
		"WCD-0.2.0-macos-arm64.zip":  "https://example.com/WCD-0.2.0-macos-arm64.zip",
		"WCD-0.2.0-macos-amd64.zip":  "https://example.com/WCD-0.2.0-macos-amd64.zip",
		"WCD-0.2.0-linux-amd64.zip":  "https://example.com/WCD-0.2.0-linux-amd64.zip",
		"SHA256SUMS.txt":             "https://example.com/SHA256SUMS.txt",
		"components-manifest.json":   "https://example.com/components-manifest.json",
		"../WCD-Setup-9.9.9.exe":     "https://example.com/evil.exe",
		"WCD-Setup-0.2.0.exe.sha256": "https://example.com/x",
	}}
	cases := []struct{ goos, goarch, want string }{
		{"windows", "amd64", "WCD-Setup-0.2.0.exe"},
		{"windows", "arm64", "WCD-Setup-0.2.0.exe"}, // arch-less name: only installer there is
		{"darwin", "arm64", "WCD-0.2.0-macos-arm64.zip"},
		{"darwin", "amd64", "WCD-0.2.0-macos-amd64.zip"},
		{"linux", "amd64", "WCD-0.2.0-linux-amd64.zip"},
		{"linux", "arm64", ""}, // no arm64 linux asset: honest ok=false
		{"freebsd", "amd64", ""},
	}
	for _, c := range cases {
		name, u, ok := PickAppAsset(rel, c.goos, c.goarch)
		if c.want == "" {
			if ok {
				t.Errorf("%s/%s: picked %q, want ok=false", c.goos, c.goarch, name)
			}
			continue
		}
		if !ok || name != c.want || !strings.HasPrefix(u, "https://") {
			t.Errorf("%s/%s: got %q %q ok=%v, want %q", c.goos, c.goarch, name, u, ok, c.want)
		}
	}
	// Windows-only release (current real shape): darwin/linux get nothing.
	winOnly := &Release{Assets: map[string]string{
		"WCD-Setup-0.1.1.exe":    "https://example.com/WCD-Setup-0.1.1.exe",
		"WCD-portable-0.1.1.zip": "https://example.com/WCD-portable-0.1.1.zip",
		"SHA256SUMS.txt":         "https://example.com/SHA256SUMS.txt",
	}}
	if _, _, ok := PickAppAsset(winOnly, "darwin", "arm64"); ok {
		t.Error("darwin must not be offered the Windows portable zip")
	}
	if _, _, ok := PickAppAsset(nil, "windows", "amd64"); ok {
		t.Error("nil release must be ok=false")
	}
	// Non-https asset URL is never selected.
	httpOnly := &Release{Assets: map[string]string{
		"WCD-Setup-0.2.0.exe": "http://example.com/WCD-Setup-0.2.0.exe",
	}}
	if _, _, ok := PickAppAsset(httpOnly, "windows", "amd64"); ok {
		t.Error("http asset must not be picked")
	}
}

func TestParseAndFetchSHA256Sums(t *testing.T) {
	h1 := strings.Repeat("a", 64)
	h2 := strings.Repeat("B", 64)
	body := h1 + "  WCD-Setup-0.2.0.exe\n" +
		h2 + " *WCD-portable-0.2.0.zip\n" +
		"# comment\n\ngarbage line\n" +
		strings.Repeat("c", 64) + "  dist/components-manifest.json\n"
	m, err := ParseSHA256Sums([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if m["WCD-Setup-0.2.0.exe"] != h1 || m["WCD-portable-0.2.0.zip"] != strings.ToLower(h2) ||
		m["components-manifest.json"] != strings.Repeat("c", 64) {
		t.Errorf("parsed = %v", m)
	}
	if _, err := ParseSHA256Sums([]byte(h1 + "  a.zip\n" + h2 + "  a.zip\n")); err == nil {
		t.Error("conflicting duplicate hashes must error")
	}
	if _, err := ParseSHA256Sums([]byte("nothing here\n")); err == nil {
		t.Error("empty sums must error")
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()
	useTestTransport(t, srv)
	got, err := FetchSHA256Sums(context.Background(), "https://github.example/SHA256SUMS.txt")
	if err != nil || got["WCD-Setup-0.2.0.exe"] != h1 {
		t.Errorf("fetch = %v, %v", got, err)
	}
	if _, err := FetchSHA256Sums(context.Background(), "http://github.example/SHA256SUMS.txt"); err == nil {
		t.Error("http sums URL must be refused")
	}
}

func TestDownloadAppUpdateSegmented(t *testing.T) {
	shrinkChunks(t, 256<<10, 4)
	data := testData(3<<20 + 12345)
	rs := &rangeServer{data: data, delay: 15 * time.Millisecond, failFrom: -1, etag: `"v2"`}
	srv := httptest.NewTLSServer(rs.handler())
	defer srv.Close()
	useTestTransport(t, srv)

	dir := t.TempDir()
	var mu sync.Mutex
	var lastDone, lastTotal int64
	progress := func(done, total int64) {
		mu.Lock()
		if done < lastDone {
			t.Errorf("progress went backwards: %d < %d", done, lastDone)
		}
		lastDone, lastTotal = done, total
		mu.Unlock()
	}
	path, err := DownloadAppUpdate(context.Background(),
		[]string{"https://github.example/WCD-Setup-0.2.0.exe"},
		dir, "WCD-Setup-0.2.0.exe", shaHex(data), progress)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("content mismatch: %v (len %d want %d)", err, len(got), len(data))
	}
	if lastDone != int64(len(data)) || lastTotal != int64(len(data)) {
		t.Errorf("final progress = %d/%d", lastDone, lastTotal)
	}
	if rs.peak.Load() < 2 {
		t.Errorf("expected parallel connections, peak=%d", rs.peak.Load())
	}
	if _, err := os.Stat(path + ".part"); !os.IsNotExist(err) {
		t.Error(".part must be gone after success")
	}
	if _, err := os.Stat(path + ".part.json"); !os.IsNotExist(err) {
		t.Error("state file must be gone after success")
	}
}

// cancelAfterProgress returns a context cancelled once progress
// reaches frac of total.
func cancelAfterProgress(frac float64) (context.Context, func(done, total int64)) {
	ctx, cancel := context.WithCancel(context.Background())
	return ctx, func(done, total int64) {
		if total > 0 && float64(done) >= frac*float64(total) {
			cancel()
		}
	}
}

func TestDownloadAppUpdateCancelAndResume(t *testing.T) {
	shrinkChunks(t, 128<<10, 2)
	data := testData(2 << 20)
	rs := &rangeServer{data: data, delay: 25 * time.Millisecond, failFrom: -1}
	srv := httptest.NewTLSServer(rs.handler())
	defer srv.Close()
	useTestTransport(t, srv)

	dir := t.TempDir()
	url := "https://github.example/WCD-Setup-0.2.0.exe"
	ctx, progress := cancelAfterProgress(0.5)
	if _, err := DownloadAppUpdate(ctx, []string{url}, dir,
		"WCD-Setup-0.2.0.exe", shaHex(data), progress); err == nil {
		t.Fatal("cancelled download must error")
	}
	part := filepath.Join(dir, "WCD-Setup-0.2.0.exe.part")
	if _, err := os.Stat(part); err != nil {
		t.Fatalf(".part must survive cancel for resume: %v", err)
	}
	if _, err := os.Stat(part + ".json"); err != nil {
		t.Fatalf("state must survive cancel for resume: %v", err)
	}

	rs.served.Store(0)
	path, err := DownloadAppUpdate(context.Background(), []string{url}, dir,
		"WCD-Setup-0.2.0.exe", shaHex(data), nil)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, data) {
		t.Fatal("resumed content mismatch")
	}
	if served := rs.served.Load(); served >= int64(len(data))*3/4 {
		t.Errorf("resume served %d bytes, want well under full %d", served, len(data))
	}
}

func TestDownloadAppUpdateCrossMirrorResumeAndFallback(t *testing.T) {
	shrinkChunks(t, 128<<10, 4)
	data := testData(2 << 20)
	// Mirror A breaks for the second half; mirror B is whole.
	a := &rangeServer{data: data, delay: 5 * time.Millisecond, failFrom: int64(len(data)) / 2}
	b := &rangeServer{data: data, failFrom: -1}
	srvA := httptest.NewTLSServer(a.handler())
	defer srvA.Close()
	srvB := httptest.NewTLSServer(b.handler())
	defer srvB.Close()
	useMirrorTransports(t, map[string]*httptest.Server{
		"mirror-a.example": srvA, "mirror-b.example": srvB,
	})
	urlA := "https://mirror-a.example/WCD-Setup-0.2.0.exe"
	urlB := "https://mirror-b.example/WCD-Setup-0.2.0.exe"

	// Within one call: A serves the first half, B fills only the rest.
	dir := t.TempDir()
	path, err := DownloadAppUpdate(context.Background(), []string{urlA, urlB}, dir,
		"WCD-Setup-0.2.0.exe", shaHex(data), nil)
	if err != nil {
		t.Fatalf("cross-mirror download: %v", err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, data) {
		t.Fatal("content mismatch")
	}
	if b.served.Load() == 0 || b.served.Load() >= int64(len(data)) {
		t.Errorf("mirror B served %d bytes; want only the missing part of %d",
			b.served.Load(), len(data))
	}

	// Across calls: cancel against A, resume against B only.
	a2 := &rangeServer{data: data, delay: 25 * time.Millisecond, failFrom: -1}
	srvA2 := httptest.NewTLSServer(a2.handler())
	defer srvA2.Close()
	useMirrorTransports(t, map[string]*httptest.Server{
		"mirror-a.example": srvA2, "mirror-b.example": srvB,
	})
	dir2 := t.TempDir()
	ctx, progress := cancelAfterProgress(0.5)
	if _, err := DownloadAppUpdate(ctx, []string{urlA}, dir2,
		"WCD-Setup-0.2.0.exe", shaHex(data), progress); err == nil {
		t.Fatal("cancelled download must error")
	}
	b.served.Store(0)
	path, err = DownloadAppUpdate(context.Background(), []string{urlB}, dir2,
		"WCD-Setup-0.2.0.exe", shaHex(data), nil)
	if err != nil {
		t.Fatalf("resume from other mirror: %v", err)
	}
	got, _ = os.ReadFile(path)
	if !bytes.Equal(got, data) {
		t.Fatal("cross-mirror resumed content mismatch")
	}
	if served := b.served.Load(); served >= int64(len(data))*3/4 {
		t.Errorf("cross-mirror resume served %d, want well under %d", served, len(data))
	}
}

func TestDownloadAppUpdateNoRangeFallback(t *testing.T) {
	shrinkChunks(t, 128<<10, 4)
	data := testData(1<<20 + 777)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Ignores Range entirely, like a plain static file host.
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Write(data)
	}))
	defer srv.Close()
	useTestTransport(t, srv)

	dir := t.TempDir()
	path, err := DownloadAppUpdate(context.Background(),
		[]string{"https://pluwen.example/WCD-Setup-0.2.0.exe"}, dir,
		"WCD-Setup-0.2.0.exe", shaHex(data), nil)
	if err != nil {
		t.Fatalf("single-connection fallback: %v", err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, data) {
		t.Fatal("content mismatch")
	}
}

func TestDownloadAppUpdateHashMismatchAndPoisonMirror(t *testing.T) {
	shrinkChunks(t, 128<<10, 4)
	good := testData(1 << 20)
	poison := testData(1 << 20)
	poison[0] ^= 0xff
	a := &rangeServer{data: poison, failFrom: -1}
	b := &rangeServer{data: good, failFrom: -1}
	srvA := httptest.NewTLSServer(a.handler())
	defer srvA.Close()
	srvB := httptest.NewTLSServer(b.handler())
	defer srvB.Close()
	useMirrorTransports(t, map[string]*httptest.Server{
		"mirror-a.example": srvA, "mirror-b.example": srvB,
	})
	urlA := "https://mirror-a.example/WCD-Setup-0.2.0.exe"
	urlB := "https://mirror-b.example/WCD-Setup-0.2.0.exe"

	// Single poisoned source: error, and no file (dest or .part) left.
	dir := t.TempDir()
	if _, err := DownloadAppUpdate(context.Background(), []string{urlA}, dir,
		"WCD-Setup-0.2.0.exe", shaHex(good), nil); err == nil {
		t.Fatal("hash mismatch must error")
	}
	for _, suffix := range []string{"", ".part", ".part.json"} {
		if _, err := os.Stat(filepath.Join(dir, "WCD-Setup-0.2.0.exe"+suffix)); !os.IsNotExist(err) {
			t.Errorf("poison download left %q behind", suffix)
		}
	}

	// Poisoned primary + good mirror: falls through to the mirror.
	dir2 := t.TempDir()
	path, err := DownloadAppUpdate(context.Background(), []string{urlA, urlB}, dir2,
		"WCD-Setup-0.2.0.exe", shaHex(good), nil)
	if err != nil {
		t.Fatalf("poison primary must fall through: %v", err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, good) {
		t.Fatal("content mismatch after mirror fallthrough")
	}
}

func TestDownloadAppUpdateValidationAndOversize(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"../evil.exe", "a/b.exe", `a\b.exe`, ".hidden.exe", "setup.bat", ""} {
		if _, err := DownloadAppUpdate(context.Background(),
			[]string{"https://example.com/x.exe"}, dir, name, "", nil); err == nil {
			t.Errorf("asset name %q must be rejected", name)
		}
	}
	if _, err := DownloadAppUpdate(context.Background(),
		[]string{"https://example.com/x.exe"}, dir, "WCD-Setup-1.exe", "notahash", nil); err == nil {
		t.Error("malformed wantSHA256 must be rejected")
	}
	if _, err := DownloadAppUpdate(context.Background(),
		[]string{"http://example.com/x.exe", "https://127.0.0.1/x.exe"}, dir,
		"WCD-Setup-1.exe", "", nil); err == nil {
		t.Error("no usable https source must error")
	}

	// Oversize: shrink the cap instead of serving 512 MiB.
	old := appUpdateMaxBytes
	appUpdateMaxBytes = 1 << 20
	t.Cleanup(func() { appUpdateMaxBytes = old })
	data := testData(2 << 20)
	rs := &rangeServer{data: data, failFrom: -1}
	srv := httptest.NewTLSServer(rs.handler())
	defer srv.Close()
	useTestTransport(t, srv)
	if _, err := DownloadAppUpdate(context.Background(),
		[]string{"https://github.example/WCD-Setup-0.2.0.exe"}, dir,
		"WCD-Setup-0.2.0.exe", shaHex(data), nil); err == nil {
		t.Fatal("oversize download must error")
	}
	if _, err := os.Stat(filepath.Join(dir, "WCD-Setup-0.2.0.exe")); !os.IsNotExist(err) {
		t.Error("oversize download must not leave a file")
	}
}

func TestDownloadAppUpdateAlreadyDownloaded(t *testing.T) {
	data := testData(100 << 10)
	rs := &rangeServer{data: data, failFrom: -1}
	srv := httptest.NewTLSServer(rs.handler())
	defer srv.Close()
	useTestTransport(t, srv)
	dir := t.TempDir()
	dest := filepath.Join(dir, "WCD-Setup-0.2.0.exe")
	if err := os.WriteFile(dest, data, 0o600); err != nil {
		t.Fatal(err)
	}
	path, err := DownloadAppUpdate(context.Background(),
		[]string{"https://github.example/WCD-Setup-0.2.0.exe"}, dir,
		"WCD-Setup-0.2.0.exe", shaHex(data), nil)
	if err != nil || path != dest {
		t.Fatalf("already-downloaded: %q %v", path, err)
	}
	if rs.rangeReqs.Load() != 0 {
		t.Error("verified existing file must not touch the network")
	}
}

func TestLaunchInstaller(t *testing.T) {
	// Command construction per platform (no silent flags on Windows).
	cases := []struct {
		goos, path, wantName string
		wantArgs             int
		wantErr              bool
	}{
		{"windows", `C:\dl\WCD-Setup-0.2.0.exe`, `C:\dl\WCD-Setup-0.2.0.exe`, 0, false},
		{"windows", `C:\dl\WCD-portable-0.2.0.zip`, "", 0, true},
		{"darwin", "/dl/WCD-0.2.0-macos-arm64.zip", "open", 1, false},
		{"darwin", "/dl/WCD.dmg", "open", 1, false},
		{"linux", "/dl/WCD-linux-amd64.AppImage", "/dl/WCD-linux-amd64.AppImage", 0, false},
		{"linux", "/dl/WCD-linux-amd64.tar.gz", "xdg-open", 1, false},
		{"linux", "/dl/evil.sh", "", 0, true},
		{"windows", `C:\dl\evil.bat`, "", 0, true},
	}
	for _, c := range cases {
		name, args, err := launchCommand(c.goos, c.path)
		if c.wantErr {
			if err == nil {
				t.Errorf("%s %s: want error, got %q %v", c.goos, c.path, name, args)
			}
			continue
		}
		if err != nil || name != c.wantName || len(args) != c.wantArgs {
			t.Errorf("%s %s: got %q %v %v", c.goos, c.path, name, args, err)
		}
		for _, a := range args {
			if a == "/S" || a == "/silent" || a == "/verysilent" {
				t.Errorf("silent flag must never be passed: %v", args)
			}
		}
	}

	// LaunchInstaller itself, with the starter faked out.
	var started *exec.Cmd
	old := startDetached
	startDetached = func(cmd *exec.Cmd) error { started = cmd; return nil }
	t.Cleanup(func() { startDetached = old })

	dir := t.TempDir()
	ext := map[string]string{"windows": ".exe", "darwin": ".zip", "linux": ".zip"}[runtime.GOOS]
	if ext == "" {
		t.Skipf("no launchable extension mapped for %s", runtime.GOOS)
	}
	p := filepath.Join(dir, "WCD-Setup-0.2.0"+ext)
	if err := os.WriteFile(p, []byte("installer bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LaunchInstaller(p); err != nil {
		t.Fatalf("launch: %v", err)
	}
	if started == nil {
		t.Fatal("starter not called")
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("installer file must not be deleted by launching")
	}
	if err := LaunchInstaller(filepath.Join(dir, "missing"+ext)); err == nil {
		t.Error("missing installer must error")
	}
	bad := filepath.Join(dir, "evil.sh")
	os.WriteFile(bad, []byte("#!/bin/sh\n"), 0o755)
	if err := LaunchInstaller(bad); err == nil {
		t.Error("non-whitelisted extension must error")
	}
	if err := LaunchInstaller(dir); err == nil {
		t.Error("directory must error")
	}
}
