package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wcd/internal/capture"
	"wcd/internal/cert"
	"wcd/internal/download"
	"wcd/internal/ffmpeg"
	"wcd/internal/proxy"
	"wcd/internal/rules"
)

func newTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	store := capture.NewStore()
	px := &proxy.Server{Rules: rules.Default(), Store: store}
	s := &Server{
		Token: "test-token-123456", Store: store, Proxy: px, Rules: rules.Default(),
		Downloads:      download.NewManager(filepath.Join(dir, "dl"), &ffmpeg.Tool{}),
		CADir:          filepath.Join(dir, "ca"),
		DiagDir:        filepath.Join(dir, "diag"),
		FFmpeg:         &ffmpeg.Tool{},
		SysProxyBackup: filepath.Join(dir, "sysproxy-backup.json"),
		DefaultSaveDir: filepath.Join(dir, "dl"),
	}
	// Fake OS operations: record order, never touch the real system.
	s.installTrustFn = func(*cert.CA) error { return nil }
	s.removeTrustFn = func(*cert.CA) error { return nil }
	s.setSysProxyFn = func(addr, backup string) error {
		return os.WriteFile(backup, []byte(`{"enabled":false}`), 0o600)
	}
	s.restoreSysProxyF = func(backup string) error {
		if _, err := os.Stat(backup); err != nil {
			return err
		}
		return nil
	}
	return s, s.Handler()
}

func doReq(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("X-Token", "test-token-123456")
	r.Host = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: non-JSON response %q", method, path, w.Body.String())
	}
	return w.Code, out
}

func TestAuthAndMethodAndBodyLimit(t *testing.T) {
	_, h := newTestServer(t)
	// No token -> 401.
	r := httptest.NewRequest("GET", "/api/health", nil)
	r.Host = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("no token: got %d want 401", w.Code)
	}
	// Wrong method -> 405.
	if code, _ := doReq(t, h, "GET", "/api/proxy/start", ""); code != 405 {
		t.Fatalf("GET start: got %d want 405", code)
	}
	if code, _ := doReq(t, h, "POST", "/api/captures", "{}"); code != 405 {
		t.Fatalf("POST captures: got %d want 405", code)
	}
	// Oversized body -> 400, unknown field -> 400.
	big := `{"capture_id":"` + strings.Repeat("x", 70<<10) + `"}`
	if code, _ := doReq(t, h, "POST", "/api/download", big); code != 400 {
		t.Fatalf("big body: got %d want 400", code)
	}
	if code, _ := doReq(t, h, "POST", "/api/download", `{"capture_id":"x","bogus":1}`); code != 400 {
		t.Fatalf("unknown field: got %d want 400", code)
	}
}

func TestCaptureStartStopWiring(t *testing.T) {
	s, h := newTestServer(t)
	code, out := doReq(t, h, "POST", "/api/proxy/start", "{}")
	if code != 200 || out["ok"] != true {
		t.Fatalf("start: %d %+v", code, out)
	}
	if out["proxy_addr"] == "" || out["proxy_running"] != true ||
		out["system_proxy_set"] != true || out["cert_trusted"] != true ||
		out["ca_exists"] != true || out["capturing"] != true {
		t.Fatalf("start state incomplete: %+v", out)
	}
	if _, err := os.Stat(s.SysProxyBackup); err != nil {
		t.Fatalf("sysproxy backup not written: %v", err)
	}
	// Idempotent second start must not overwrite the backup with our own proxy.
	code, out = doReq(t, h, "POST", "/api/proxy/start", "{}")
	if code != 200 || out["capturing"] != true {
		t.Fatalf("second start: %d %+v", code, out)
	}
	code, out = doReq(t, h, "POST", "/api/proxy/stop", "{}")
	if code != 200 || out["ok"] != true || out["proxy_running"] != false ||
		out["system_proxy_set"] != false || out["capturing"] != false {
		t.Fatalf("stop: %d %+v", code, out)
	}
	if _, err := os.Stat(s.SysProxyBackup); !os.IsNotExist(err) {
		t.Fatalf("backup should be removed after restore, stat err=%v", err)
	}
}

func TestCaptureStartTrustFailureIsHonest(t *testing.T) {
	s, h := newTestServer(t)
	s.installTrustFn = func(*cert.CA) error { return errors.New("user cancelled") }
	setCalled := false
	s.setSysProxyFn = func(addr, backup string) error { setCalled = true; return nil }
	code, out := doReq(t, h, "POST", "/api/proxy/start", "{}")
	if code == 200 || out["ok"] != false {
		t.Fatalf("trust failure must not report success: %d %+v", code, out)
	}
	if setCalled {
		t.Fatal("system proxy must not be set when trust installation failed")
	}
	if out["cert_trusted"] != false || out["system_proxy_set"] != false || out["capturing"] != false {
		t.Fatalf("partial state wrong: %+v", out)
	}
	if !strings.Contains(fmt.Sprint(out["error"]), "证书信任安装失败") {
		t.Fatalf("error should explain: %+v", out)
	}
	// Proxy is running for manual setup; stop must still clean it up.
	if code, out := doReq(t, h, "POST", "/api/proxy/stop", "{}"); code != 200 || out["proxy_running"] != false {
		t.Fatalf("stop after partial start: %d %+v", code, out)
	}
}

func TestStopRestoreFailureKeepsProxyRunning(t *testing.T) {
	s, h := newTestServer(t)
	if code, _ := doReq(t, h, "POST", "/api/proxy/start", "{}"); code != 200 {
		t.Fatalf("start %d", code)
	}
	s.restoreSysProxyF = func(string) error { return errors.New("registry locked") }
	code, out := doReq(t, h, "POST", "/api/proxy/stop", "{}")
	if code == 200 || out["ok"] != false {
		t.Fatalf("restore failure must not report success: %d %+v", code, out)
	}
	if out["proxy_running"] != true || out["system_proxy_set"] != true {
		t.Fatalf("proxy must keep running when restore fails: %+v", out)
	}
	// Recover and stop cleanly.
	s.restoreSysProxyF = func(string) error { return nil }
	if code, _ := doReq(t, h, "POST", "/api/proxy/stop", "{}"); code != 200 {
		t.Fatalf("stop retry %d", code)
	}
}

func TestCertUninstallHonest(t *testing.T) {
	s, h := newTestServer(t)
	if code, _ := doReq(t, h, "POST", "/api/proxy/start", "{}"); code != 200 {
		t.Fatalf("start %d", code)
	}
	s.removeTrustFn = func(*cert.CA) error { return errors.New("store locked") }
	code, out := doReq(t, h, "POST", "/api/cert/uninstall", "{}")
	if code == 200 || out["ok"] != false {
		t.Fatalf("uninstall trust failure must not report success: %d %+v", code, out)
	}
	if out["system_proxy_set"] != false || out["proxy_running"] != false {
		t.Fatalf("network should still be restored: %+v", out)
	}
	s.removeTrustFn = func(*cert.CA) error { return nil }
	code, out = doReq(t, h, "POST", "/api/cert/uninstall", "{}")
	if code != 200 || out["ok"] != true || out["ca_exists"] != false || out["cert_trusted"] != false {
		t.Fatalf("uninstall: %d %+v", code, out)
	}
}

func seedCapture(s *Server) {
	s.Store.Add([]capture.Item{{
		ID: "cap1", Title: "测试视频", Author: "作者", HasKey: true, DecodeKey: 42,
		MediaURL: "https://finder.video.qq.com/original.mp4", FileSize: 20 << 20,
		SourceHost: "channels.weixin.qq.com", CapturedAt: time.Now(),
		Specs: []capture.Spec{
			{Width: 720, Height: 1280, Bitrate: 2_000_000, URL: "https://finder.video.qq.com/720.mp4", FileSize: 15 << 20},
			{Width: 1080, Height: 1920, Bitrate: 4_000_000, URL: "https://finder.video.qq.com/1080.mp4", FileSize: 30 << 20},
			{Width: 360, Height: 640, Bitrate: 800_000, URL: "https://finder.video.qq.com/360.mp4", FileSize: 6 << 20},
		},
	}})
}

func TestCapturesViewFields(t *testing.T) {
	s, h := newTestServer(t)
	seedCapture(s)
	code, out := doReq(t, h, "GET", "/api/captures", "")
	if code != 200 {
		t.Fatalf("captures %d", code)
	}
	items := out["items"].([]any)
	it := items[0].(map[string]any)
	if it["quality_label"] == "" || it["size_bytes"].(float64) == 0 || it["duration_sec"].(float64) == 0 {
		t.Fatalf("capture view missing duration/quality/size: %+v", it)
	}
	if it["duration_estimated"] != true {
		t.Fatalf("duration must be flagged estimated: %+v", it)
	}
	if _, leaked := it["decode_key"]; leaked {
		t.Fatal("decode_key must not be exposed in captures list")
	}
	if _, leaked := it["media_url"]; leaked {
		t.Fatal("media_url must not be exposed in captures list")
	}
}

func TestDownloadQualityAndSaveDir(t *testing.T) {
	s, h := newTestServer(t)
	seedCapture(s)
	dir := filepath.Join(t.TempDir(), "sub", "dir")
	body := fmt.Sprintf(`{"capture_id":"cap1","mode":"video","quality":"720p","save_dir":%q}`, dir)
	code, out := doReq(t, h, "POST", "/api/download", body)
	if code != 200 || out["ok"] != true {
		t.Fatalf("download: %d %+v", code, out)
	}
	if !strings.Contains(fmt.Sprint(out["quality_applied"]), "720") {
		t.Fatalf("quality not applied: %+v", out)
	}
	if out["save_dir"] != dir {
		t.Fatalf("save_dir mismatch: %+v want %s", out, dir)
	}
	// Default manager dir must be untouched (no cross-request mutation).
	if s.Downloads.Dir == dir {
		t.Fatal("Downloads.Dir was mutated by request")
	}
	// Task list shows the task with save_dir/quality; failure reason and
	// output path fields exist (download will fail: fake host).
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, tasks := doReq(t, h, "GET", "/api/tasks", "")
		list := tasks["items"].([]any)
		if len(list) == 1 {
			tk := list[0].(map[string]any)
			if tk["save_dir"] != dir || !strings.Contains(fmt.Sprint(tk["quality_applied"]), "720") {
				t.Fatalf("task meta wrong: %+v", tk)
			}
			if tk["status"] == "failed" {
				if tk["error"] == "" || tk["error"] == nil {
					t.Fatalf("failed task must carry error reason: %+v", tk)
				}
				break
			}
			if tk["status"] == "done" {
				t.Fatalf("fake host download should not succeed: %+v", tk)
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("task never reached failed state")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Per-kind dirs: video/audio/image each honoured and echoed.
	vd := filepath.Join(t.TempDir(), "v")
	ad := filepath.Join(t.TempDir(), "a")
	id := filepath.Join(t.TempDir(), "i")
	body = fmt.Sprintf(`{"capture_id":"cap1","mode":"video_audio","video_dir":%q,"audio_dir":%q,"image_dir":%q}`, vd, ad, id)
	code, out = doReq(t, h, "POST", "/api/download", body)
	if code != 200 || out["video_dir"] != vd || out["audio_dir"] != ad || out["image_dir"] != id {
		t.Fatalf("per-kind dirs: %d %+v", code, out)
	}
	// Bad quality / bad save_dir / bad mode are 400s, not silent ignores.
	for _, b := range []string{
		`{"capture_id":"cap1","quality":"ultra-hd-9000"}`,
		`{"capture_id":"cap1","save_dir":"relative/path"}`,
		`{"capture_id":"cap1","audio_dir":"relative/path"}`,
		`{"capture_id":"cap1","mode":"everything"}`,
		`{"capture_id":"nope"}`,
	} {
		code, out := doReq(t, h, "POST", "/api/download", b)
		if code == 200 || out["ok"] != false {
			t.Fatalf("body %s should fail: %d %+v", b, code, out)
		}
	}
}

func TestExpandSaveDirTilde(t *testing.T) {
	home, _ := os.UserHomeDir()
	got, err := ExpandSaveDir("~/wcd-test-save-dir")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(got)
	if got != filepath.Join(home, "wcd-test-save-dir") {
		t.Fatalf("tilde expansion: %s", got)
	}
	if _, err := ExpandSaveDir("relative"); err == nil {
		t.Fatal("relative path must be rejected")
	}
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, []byte("x"), 0o644)
	if _, err := ExpandSaveDir(f); err == nil {
		t.Fatal("existing file must be rejected as save dir")
	}
}

func TestDiagExportsRealFile(t *testing.T) {
	s, h := newTestServer(t)
	seedCapture(s)
	code, out := doReq(t, h, "POST", "/api/diag", "{}")
	if code != 200 || out["ok"] != true {
		t.Fatalf("diag: %d %+v", code, out)
	}
	path := out["path"].(string)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("diag file not real: %v", err)
	}
	var rep map[string]any
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("diag file not JSON: %v", err)
	}
	if rep["app_version"] != Version || rep["env"] == nil || rep["captures"] == nil {
		t.Fatalf("diag report incomplete: %s", b)
	}
	if strings.Contains(string(b), "original.mp4") || strings.Contains(string(b), "\"decode_key\"") {
		t.Fatalf("diag must not contain media URLs/keys: %s", b)
	}
	// Second export in the same second must not overwrite the first.
	_, out2 := doReq(t, h, "POST", "/api/diag", "{}")
	if out2["path"] == path {
		t.Fatal("diag exports collided on filename")
	}
	_ = s
}

func TestUpdateCheckFailureNotLatest(t *testing.T) {
	s, h := newTestServer(t)
	s.UpdateRepo = "bad repo with spaces"
	code, out := doReq(t, h, "GET", "/api/update/check", "")
	if code == 200 || out["ok"] != false {
		t.Fatalf("invalid repo must fail: %d %+v", code, out)
	}
	if _, present := out["has_update"]; present {
		t.Fatalf("failed check must not claim has_update state: %+v", out)
	}
}

func TestConcurrentSaveDirsNoRace(t *testing.T) {
	s, h := newTestServer(t)
	seedCapture(s)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			dir := filepath.Join(t.TempDir(), fmt.Sprintf("d%d", i))
			body := fmt.Sprintf(`{"capture_id":"cap1","quality":"best","save_dir":%q}`, dir)
			r := httptest.NewRequest("POST", "/api/download", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Token", "test-token-123456")
			r.Host = "127.0.0.1:12345"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 {
				t.Errorf("concurrent download %d: %d %s", i, w.Code, w.Body.String())
			}
			doReq(t, h, "GET", "/api/tasks", "")
			doReq(t, h, "GET", "/api/detect", "")
		}(i)
	}
	wg.Wait()
	_, out := doReq(t, h, "GET", "/api/tasks", "")
	items := out["items"].([]any)
	if got := len(items); got != 8 {
		t.Fatalf("want 8 tasks across managers, got %d", got)
	}
	// Downloads run async against a real CDN host; cancel them and
	// wait for terminal states so no goroutine is still writing into
	// the TempDirs when the test cleanup removes them (flaky
	// "directory not empty" on macOS CI).
	for _, it := range items {
		id := it.(map[string]any)["id"].(string)
		doReq(t, h, "POST", "/api/tasks/"+id+"/cancel", "")
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, out = doReq(t, h, "GET", "/api/tasks", "")
		terminal := 0
		for _, it := range out["items"].([]any) {
			switch it.(map[string]any)["status"] {
			case "done", "failed", "cancelled":
				terminal++
			}
		}
		if terminal == 8 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tasks not terminal after cancel: %v", out["items"])
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestWrapFailClosedEmptyTokenAndHost(t *testing.T) {
	// Empty token: nobody is served, even with a loopback Host.
	s := &Server{}
	h := s.Handler()
	r := httptest.NewRequest("GET", "/api/health", nil)
	r.Host = "127.0.0.1:9999"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("empty token must fail closed with 403, got %d", w.Code)
	}
	// Non-loopback Host (DNS rebinding shape): 403 even with valid token.
	_, h2 := newTestServer(t)
	for _, host := range []string{"evil.example.com", "192.168.1.5:1234", "example.com:80", ""} {
		r := httptest.NewRequest("GET", "/api/health", nil)
		r.Host = host
		r.Header.Set("X-Token", "test-token-123456")
		w := httptest.NewRecorder()
		h2.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("host %q must be 403, got %d", host, w.Code)
		}
	}
	for _, host := range []string{"127.0.0.1", "127.0.0.1:8080", "127.5.0.9:1", "localhost", "localhost:8080", "[::1]:8080", "::1"} {
		if !isLoopbackHost(host) {
			t.Errorf("host %q must be loopback", host)
		}
	}
	for _, host := range []string{"0.0.0.0", "10.0.0.1", "localhost.evil.com", "evil-localhost", ""} {
		if isLoopbackHost(host) {
			t.Errorf("host %q must not be loopback", host)
		}
	}
}

func TestExpandSaveDirVarsAndSensitive(t *testing.T) {
	home, _ := os.UserHomeDir()
	t.Setenv("WCD_SECRET_PROBE", "/etc")
	for _, raw := range []string{
		"$WCD_SECRET_PROBE/x", "${WCD_SECRET_PROBE}/x", "%WCD_SECRET_PROBE%\\x",
		"$HOME/../../etc", "/etc/wcd-x", "/usr/local/wcd-x", "/",
		`\\server\share\dl`, "//server/share/dl", "~root/dl",
		filepath.Join(home, ".ssh", "dl"), filepath.Join(home, ".wcd", "dl"),
	} {
		if got, err := ExpandSaveDir(raw); err == nil {
			t.Errorf("ExpandSaveDir(%q) = %q, must be rejected", raw, got)
			os.RemoveAll(got)
		}
	}
	// Whitelisted vars expand; ordinary absolute user dirs stay allowed.
	t.Setenv("USERPROFILE", home)
	got, err := ExpandSaveDir("%USERPROFILE%/wcd-test-save-dir2")
	if err != nil {
		t.Fatalf("%%USERPROFILE%% expansion: %v", err)
	}
	defer os.RemoveAll(got)
	if got != filepath.Join(home, "wcd-test-save-dir2") {
		t.Fatalf("USERPROFILE expansion: %s", got)
	}
	plain := filepath.Join(t.TempDir(), "my downloads")
	if _, err := ExpandSaveDir(plain); err != nil {
		t.Fatalf("plain absolute user dir must stay allowed: %v", err)
	}
	// Windows system trees rejected, other-drive download folder allowed
	// (unit-level: D:\ is not absolute on this OS).
	if !isSensitiveSaveDir(`C:\Windows\System32\dl`) ||
		!isSensitiveSaveDir(`D:\Program Files\dl`) ||
		isSensitiveSaveDir(`D:\Downloads\视频号`) ||
		isSensitiveSaveDir(`C:\Users\x\Videos`) {
		t.Fatal("windows sensitive-dir classification wrong")
	}
	// Symlink into a sensitive dir is caught via resolution.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/etc", link); err == nil {
		if _, err := ExpandSaveDir(filepath.Join(link, "wcd-x")); err == nil {
			t.Fatal("symlink into /etc must be rejected")
		}
	}
}

func TestTaskMetaPruneAndCap(t *testing.T) {
	s, _ := newTestServer(t)
	s.mu.Lock()
	s.taskMeta = map[string]*taskMeta{}
	for i := 0; i < maxTaskMeta+10; i++ {
		id := fmt.Sprintf("t%d", i)
		s.taskMeta[id] = &taskMeta{createdAt: time.Now()}
		s.taskMetaOrder = append(s.taskMetaOrder, id)
	}
	s.pruneTaskMetaLocked(nil)
	if len(s.taskMeta) != maxTaskMeta || len(s.taskMetaOrder) != maxTaskMeta {
		t.Fatalf("cap: meta=%d order=%d", len(s.taskMeta), len(s.taskMetaOrder))
	}
	if _, ok := s.taskMeta["t0"]; ok {
		t.Fatal("oldest meta must be evicted first")
	}
	// Live-set pruning drops vanished tasks and syncs order.
	s.pruneTaskMetaLocked(map[string]bool{"t9999": true})
	if len(s.taskMeta) != 0 || len(s.taskMetaOrder) != 0 {
		t.Fatalf("live prune: meta=%d order=%d", len(s.taskMeta), len(s.taskMetaOrder))
	}
	s.mu.Unlock()
	// taskViews prunes meta whose task no manager lists.
	s.mu.Lock()
	s.taskMeta["ghost"] = &taskMeta{}
	s.taskMetaOrder = []string{"ghost"}
	s.mu.Unlock()
	_ = s.taskViews()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.taskMeta) != 0 {
		t.Fatal("taskViews must prune ghost meta")
	}
}

func TestCertUninstallKeepsFilesOnTrustFailure(t *testing.T) {
	s, h := newTestServer(t)
	if code, _ := doReq(t, h, "POST", "/api/proxy/start", "{}"); code != 200 {
		t.Fatalf("start %d", code)
	}
	s.removeTrustFn = func(*cert.CA) error { return errors.New("store locked") }
	if code, _ := doReq(t, h, "POST", "/api/cert/uninstall", "{}"); code == 200 {
		t.Fatal("trust failure must not report success")
	}
	// ca.crt kept so the fingerprint survives for a retry.
	if _, err := os.Stat(filepath.Join(s.CADir, "ca.crt")); err != nil {
		t.Fatalf("ca.crt must be kept after trust failure: %v", err)
	}
	s.removeTrustFn = func(*cert.CA) error { return nil }
	if code, out := doReq(t, h, "POST", "/api/cert/uninstall", "{}"); code != 200 || out["ca_exists"] != false {
		t.Fatalf("retry uninstall: %d %+v", code, out)
	}
	// Uninstall with no CA files at all is an honest no-op success
	// (fake removeTrustFn stands in for the store check).
	if code, out := doReq(t, h, "POST", "/api/cert/uninstall", "{}"); code != 200 || out["ok"] != true {
		t.Fatalf("uninstall with no CA: %d %+v", code, out)
	}
}

func TestFFmpegManifestURLDefaultAndOverride(t *testing.T) {
	// Unconfigured: this project's GitHub Release components manifest,
	// never "not configured".
	s := &Server{}
	if got := s.ffmpegManifestURL(); got != ffmpeg.DefaultManifestURL {
		t.Fatalf("default manifest URL=%q want %q", got, ffmpeg.DefaultManifestURL)
	}
	// WCD_FFMPEG_MANIFEST override (wired into the field by main) wins.
	s.FFmpegManifestURL = "https://example.com/custom-manifest.json"
	if got := s.ffmpegManifestURL(); got != "https://example.com/custom-manifest.json" {
		t.Fatalf("override manifest URL=%q", got)
	}
	s.FFmpegManifestURL = "  "
	if got := s.ffmpegManifestURL(); got != ffmpeg.DefaultManifestURL {
		t.Fatalf("blank override must fall back to default: %q", got)
	}
}
