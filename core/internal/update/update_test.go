package update

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestMain doubles as the fake ffmpeg for the install smoke test: when
// the installer smoke-runs the extracted copy of this test binary, it
// prints a version line and exits instead of running tests. A real
// executable (PE on Windows, hence the .exe name in the fixture) is
// required there; a #!/bin/sh script named "ffmpeg" cannot execute.
func TestMain(m *testing.M) {
	if os.Getenv("WCD_UPDATE_TEST_FAKE_FFMPEG") == "1" {
		fmt.Println("ffmpeg version 9.1-test")
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// rewriteTransport sends requests for a public test hostname to a local
// httptest TLS server. Tests therefore use real public https URLs and
// the production URL/redirect policy stays fully enforced; only the
// dial target is faked, via the unexported transportOverride (nil in
// production, where safeTransport + SafeDialContext are used).
type rewriteTransport struct {
	target *url.URL
	base   http.RoundTripper
}

func (rt rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = rt.target.Scheme
	clone.URL.Host = rt.target.Host
	clone.Host = rt.target.Host
	return rt.base.RoundTrip(clone)
}

func useTestTransport(t *testing.T, srv *httptest.Server) {
	t.Helper()
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	old := transportOverride
	transportOverride = rewriteTransport{target: target, base: srv.Client().Transport}
	t.Cleanup(func() { transportOverride = old })
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.0-beta.10", "1.2.0-beta.2", 1}, // audit: lexicographic got this wrong
		{"1.2.0-beta.2", "1.2.0-beta.10", -1},
		{"v1.2.0", "1.2.0-beta.10", 1}, // release > prerelease
		{"1.2.0-rc.1", "1.2.0-beta.10", 1},
		{"1.2.0-alpha.1", "1.2.0-beta.1", -1},
		{"0.1.0-prototype", "0.1.0", -1},
		{"1.10.0", "1.9.9", 1},
		{"1.2", "1.2.0", 0},
		{"1.2.0+build5", "1.2.0", 0},
		{"9.1", "9.0.2", 1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
	if !IsNewer("1.2.0-beta.9", "1.2.0-beta.10") {
		t.Error("beta.10 must be newer than beta.9")
	}
}

func TestManifestValidateFailClosed(t *testing.T) {
	good := Manifest{SchemaVersion: 1, Components: []Component{{
		ID: "ffmpeg", Version: "9.1", DefaultPolicy: PolicyNotify,
		Assets: []ComponentAsset{{
			Platform: "windows", Arch: "amd64",
			URLs:   []string{"https://example.com/f.zip"},
			SHA256: strings.Repeat("a", 64), Archive: "zip",
			Extract: map[string]string{"bin/ffmpeg.exe": "ffmpeg.exe"},
		}},
	}}}
	if err := good.Validate(); err != nil {
		t.Fatalf("good manifest rejected: %v", err)
	}
	bad := good
	bad.Components = append([]Component{}, good.Components...)
	bad.Components[0].Assets = append([]ComponentAsset{}, good.Components[0].Assets...)
	bad.Components[0].Assets[0].SHA256 = "" // unpinned -> refuse
	if err := bad.Validate(); err == nil {
		t.Error("unpinned sha256 must be rejected")
	}
	bad.Components[0].Assets[0].SHA256 = strings.Repeat("a", 64)
	bad.Components[0].Assets[0].URLs = []string{"http://example.com/f.zip"}
	if err := bad.Validate(); err == nil {
		t.Error("http asset URL must be rejected")
	}
}

func TestManifestSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{SchemaVersion: 1, Components: []Component{
		{ID: "rules", Version: "2", DefaultPolicy: PolicyAuto},
	}}
	body, _ := m.CanonicalBytes()
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	if err := m.VerifySignature(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	m.Components[0].Version = "3" // tamper after signing
	if err := m.VerifySignature(base64.StdEncoding.EncodeToString(pub)); err == nil {
		t.Error("tampered manifest must fail signature check")
	}
}

func makeZip(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	zw.Close()
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestInstallComponentHashMismatchNeverInstalls(t *testing.T) {
	zipBytes, _ := makeZip(t, map[string]string{"ffmpeg": "#!/bin/sh\necho hi\n"})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(zipBytes)
	}))
	defer srv.Close()
	useTestTransport(t, srv)

	root := t.TempDir()
	comp := &Component{ID: "ffmpeg", Version: "9.1", DefaultPolicy: PolicyNotify}
	asset := &ComponentAsset{
		Platform: "linux", Arch: "amd64",
		URLs:    []string{"https://components.example/f.zip"},
		SHA256:  strings.Repeat("0", 64), // wrong on purpose
		Archive: "zip",
		Extract: map[string]string{"ffmpeg": "ffmpeg"},
	}
	if _, err := InstallComponent(context.Background(), comp, asset, root); err == nil {
		t.Fatal("hash mismatch must fail")
	}
	if _, err := os.Stat(filepath.Join(root, "ffmpeg")); !os.IsNotExist(err) {
		t.Error("nothing may be installed on hash mismatch")
	}
}

func TestInstallComponentSwapAndRollback(t *testing.T) {
	// Fake ffmpeg/ffprobe are copies of this test binary (see TestMain);
	// Windows needs the .exe suffix for the smoke exec to find/run it.
	exeName, probeName := "ffmpeg", "ffprobe"
	if runtime.GOOS == "windows" {
		exeName, probeName = "ffmpeg.exe", "ffprobe.exe"
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfBytes, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WCD_UPDATE_TEST_FAKE_FFMPEG", "1")
	zipBytes, sum := makeZip(t, map[string]string{
		"bin/" + exeName: string(selfBytes), "bin/" + probeName: string(selfBytes),
		"LICENSE": "GPL text", "evil.sh": "rm -rf /",
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(zipBytes)
	}))
	defer srv.Close()
	useTestTransport(t, srv)

	root := t.TempDir()
	// Pre-existing old install.
	os.MkdirAll(filepath.Join(root, "ffmpeg"), 0o755)
	os.WriteFile(filepath.Join(root, "ffmpeg", exeName), []byte("old"), 0o755)

	comp := &Component{ID: "ffmpeg", Version: "9.1", DefaultPolicy: PolicyNotify}
	asset := &ComponentAsset{
		Platform: runtime.GOOS, Arch: runtime.GOARCH,
		URLs: []string{"https://components.example/f.zip"}, SHA256: sum, Archive: "zip",
		Extract: map[string]string{"bin/" + exeName: exeName, "bin/" + probeName: probeName,
			"LICENSE": "LICENSE"},
		SmokeArgs: []string{"-version"}, SmokeContains: "ffmpeg version 9.1",
	}
	res, err := InstallComponent(context.Background(), comp, asset, root)
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if res.Version != "9.1" {
		t.Errorf("version = %q", res.Version)
	}
	if _, err := os.Stat(filepath.Join(root, "ffmpeg", "evil.sh")); !os.IsNotExist(err) {
		t.Error("unlisted archive member must not be extracted")
	}
	bak, _ := os.ReadFile(filepath.Join(root, "ffmpeg.bak", exeName))
	if string(bak) != "old" {
		t.Error("previous install must be kept as .bak for rollback")
	}
	if err := RollbackComponent(root, "ffmpeg"); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	now, _ := os.ReadFile(filepath.Join(root, "ffmpeg", exeName))
	if string(now) != "old" {
		t.Error("rollback must restore the old binary")
	}
}

// Mac FFmpeg ships ffmpeg/ffprobe as two separate zips: the extra
// archive must be downloaded, hash-verified and extracted into the
// same component dir, and an unpinned/colliding extra must be refused.
func TestInstallComponentExtraAssets(t *testing.T) {
	exeName, probeName := "ffmpeg", "ffprobe"
	if runtime.GOOS == "windows" {
		exeName, probeName = "ffmpeg.exe", "ffprobe.exe"
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfBytes, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WCD_UPDATE_TEST_FAKE_FFMPEG", "1")
	mainZip, mainSum := makeZip(t, map[string]string{exeName: string(selfBytes)})
	probeZip, probeSum := makeZip(t, map[string]string{probeName: string(selfBytes)})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "ffprobe") {
			w.Write(probeZip)
			return
		}
		w.Write(mainZip)
	}))
	defer srv.Close()
	useTestTransport(t, srv)

	root := t.TempDir()
	comp := &Component{ID: "ffmpeg", Version: "9.1", DefaultPolicy: PolicyNotify}
	asset := &ComponentAsset{
		Platform: runtime.GOOS, Arch: runtime.GOARCH,
		URLs: []string{"https://components.example/ffmpeg.zip"}, SHA256: mainSum,
		Archive: "zip", Extract: map[string]string{exeName: exeName},
		SmokeArgs: []string{"-version"}, SmokeContains: "ffmpeg version 9.1",
		ExtraAssets: []ComponentExtraAsset{{
			URLs: []string{"https://components.example/ffprobe.zip"}, SHA256: probeSum,
			Archive: "zip", Extract: map[string]string{probeName: probeName},
		}},
	}
	res, err := InstallComponent(context.Background(), comp, asset, root)
	if err != nil {
		t.Fatalf("install with extra asset failed: %v", err)
	}
	for _, name := range []string{exeName, probeName} {
		if _, err := os.Stat(filepath.Join(root, "ffmpeg", name)); err != nil {
			t.Errorf("installed file missing: %s", name)
		}
	}
	if len(res.Files) != 2 {
		t.Errorf("files = %v, want ffmpeg+ffprobe", res.Files)
	}
	// Unpinned extra hash and colliding destination must fail Validate.
	bad := *asset
	bad.ExtraAssets = []ComponentExtraAsset{{
		URLs: []string{"https://components.example/ffprobe.zip"}, SHA256: "",
		Archive: "zip", Extract: map[string]string{probeName: probeName},
	}}
	if err := bad.Validate(); err == nil {
		t.Error("unpinned extra asset must be refused")
	}
	bad.ExtraAssets[0].SHA256 = probeSum
	bad.ExtraAssets[0].Extract = map[string]string{probeName: exeName}
	if err := bad.Validate(); err == nil {
		t.Error("colliding extract destination must be refused")
	}
}

func TestDownloadVerifiedOversizeAndMirrorFallback(t *testing.T) {
	good := []byte("hello component")
	sum := sha256.Sum256(good)
	want := hex.EncodeToString(sum[:])
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("tampered bytes!!"))
	}))
	defer bad.Close()
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(good)
	}))
	defer okSrv.Close()
	// Fallback is exercised with a dead URL first, then the good server.
	useTestTransport(t, okSrv)

	dest := filepath.Join(t.TempDir(), "c.bin")
	// Dead first source: a public https URL nothing listens on in tests
	// would be slow/flaky; an https URL refused by policy (loopback
	// literal) exercises the same fall-through path deterministically.
	urls := []string{"https://127.0.0.1:1/dead", "https://components.example/c.bin"}
	if err := DownloadVerified(context.Background(), urls, dest, want, 1<<20); err != nil {
		t.Fatalf("mirror fallback failed: %v", err)
	}
	// Oversize cap: 5-byte cap must reject the 15-byte body.
	dest2 := filepath.Join(t.TempDir(), "c2.bin")
	if err := DownloadVerified(context.Background(), []string{"https://components.example/c.bin"}, dest2, want, 5); err == nil {
		t.Error("oversize download must be rejected")
	}
	if _, err := os.Stat(dest2); !os.IsNotExist(err) {
		t.Error("oversize download must not leave a file")
	}
	_ = bad
}

func TestMirrorAssetOrder(t *testing.T) {
	cfg := MirrorConfig{EnzonicBase: "https://mirror.example/wcd/", PluwenBase: "https://pluwen.example/share"}
	urls := cfg.AssetURLs("WCD-Setup.exe", "https://github.com/x/y/releases/download/v1/WCD-Setup.exe")
	if len(urls) != 3 || !strings.Contains(urls[0], "github.com") ||
		!strings.Contains(urls[1], "mirror.example") || !strings.Contains(urls[2], "pluwen.example") {
		t.Errorf("order must be GitHub -> Enzonic -> pluwen, got %v", urls)
	}
	empty := MirrorConfig{}.AssetURLs("a.zip", "")
	if len(empty) != 0 {
		t.Errorf("unconfigured mirrors must be skipped, got %v", empty)
	}
}

func TestManifestJSONRoundTrip(t *testing.T) {
	// No release key is pinned, so parsing requires explicit dev mode.
	t.Setenv(AllowUnsignedManifestEnv, "1")
	m := Manifest{SchemaVersion: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Components: []Component{
		{ID: "app", Version: "0.2.0", DefaultPolicy: PolicyNotify},
		{ID: "qt-runtime", Version: "6.8", DefaultPolicy: PolicyOff, BundledWithApp: true},
	}}
	data, _ := json.Marshal(m)
	parsed, err := ParseManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Find("qt-runtime") == nil {
		t.Error("Find failed")
	}
}

func TestValidOwnerRepo(t *testing.T) {
	for _, ok := range []string{"kaylechou/wechat-channels-downloader", "a/b", "a.b/c_d-e"} {
		if !ValidOwnerRepo(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "noslash", "a/b/c", "../etc", "a/../b", "a/b?x=1",
		"https://evil.example/a", "a b/c", "/b", "a/", "a//b"} {
		if ValidOwnerRepo(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

// H-01: with no release key pinned, ParseManifest must fail closed;
// only explicit developer mode (env=1) lets an unsigned manifest in,
// and once a key is pinned a valid signature is mandatory.
func TestParseManifestFailClosedWithoutPinnedKey(t *testing.T) {
	if PinnedManifestPubKey != "" {
		t.Skip("release key pinned; unsigned-manifest path no longer applies")
	}
	m := Manifest{SchemaVersion: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Components: []Component{
		{ID: "ffmpeg", Version: "9.1", DefaultPolicy: PolicyNotify},
	}}
	data, _ := json.Marshal(m)
	t.Setenv(AllowUnsignedManifestEnv, "")
	if _, err := ParseManifest(data); err == nil {
		t.Fatal("unsigned manifest must be refused while no key is pinned")
	}
	t.Setenv(AllowUnsignedManifestEnv, "yes") // only exact "1" counts
	if _, err := ParseManifest(data); err == nil {
		t.Fatal("dev mode must require the exact value 1")
	}
	t.Setenv(AllowUnsignedManifestEnv, "1")
	if _, err := ParseManifest(data); err != nil {
		t.Fatalf("explicit dev mode must accept: %v", err)
	}
	// Pin a throwaway test key: unsigned and tampered manifests refuse,
	// correctly signed accepts even without dev mode.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := pinnedManifestPubKey
	pinnedManifestPubKey = base64.StdEncoding.EncodeToString(pub)
	defer func() { pinnedManifestPubKey = old }()
	t.Setenv(AllowUnsignedManifestEnv, "")
	if _, err := ParseManifest(data); err == nil {
		t.Fatal("unsigned manifest must be refused once a key is pinned")
	}
	body, _ := m.CanonicalBytes()
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	signed, _ := json.Marshal(m)
	if _, err := ParseManifest(signed); err != nil {
		t.Fatalf("validly signed manifest rejected: %v", err)
	}
	m.Components[0].Version = "9.2"
	tampered, _ := json.Marshal(m)
	if _, err := ParseManifest(tampered); err == nil {
		t.Fatal("tampered manifest must be refused")
	}
}

// H-02: production client shape + redirect/initial-URL policy.
func TestSafeClientAndURLPolicy(t *testing.T) {
	if transportOverride != nil {
		t.Fatal("transport override must be nil outside tests")
	}
	tr, ok := newSafeClient(0).Transport.(*http.Transport)
	if !ok {
		t.Fatal("production transport must be *http.Transport")
	}
	if tr.Proxy != nil {
		t.Error("Proxy must be nil")
	}
	if tr.DialContext == nil {
		t.Error("DialContext must be rules.SafeDialContext")
	}
	for _, bad := range []string{
		"http://example.com/f.zip", "https://127.0.0.1/f.zip",
		"https://[::1]/f.zip", "https://10.0.0.1/f.zip",
		"https://192.168.1.1/f.zip", "https://169.254.169.254/latest",
		"https://localhost/f.zip", "https://x.local/f.zip",
		"https://user:pass@example.com/f.zip", "https:///f.zip",
	} {
		if err := validateHTTPSURL(bad); err == nil {
			t.Errorf("must refuse %s", bad)
		}
	}
	if err := validateHTTPSURL("https://github.com/a/b/releases/download/v1/f.zip"); err != nil {
		t.Errorf("public https must pass: %v", err)
	}
	// Redirects to http or to a private literal are refused mid-chain.
	for _, target := range []string{"http://example.com/f.zip", "https://127.0.0.1/f.zip"} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target, http.StatusFound)
		}))
		useTestTransport(t, srv)
		dest := filepath.Join(t.TempDir(), "f.bin")
		err := DownloadVerified(context.Background(),
			[]string{"https://components.example/f.zip"}, dest, strings.Repeat("a", 64), 1<<20)
		if err == nil {
			t.Errorf("redirect to %s must be refused", target)
		}
		srv.Close()
	}
}

// H-03 + I-03: extraction counts actual streamed bytes (per-file and
// total), cleans partial files, and sets doc/exec permissions.
func TestExtractStreamingLimitsAndPerms(t *testing.T) {
	oldFile, oldTotal, oldEntries := maxExtractFileBytes, maxExtractBytes, maxZipEntries
	defer func() { maxExtractFileBytes, maxExtractBytes, maxZipEntries = oldFile, oldTotal, oldEntries }()

	write := func(files map[string]string) string {
		data, _ := makeZip(t, files)
		p := filepath.Join(t.TempDir(), "a.zip")
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Per-file: 100 actual bytes against a 10-byte cap.
	maxExtractFileBytes, maxExtractBytes = 10, 1<<20
	stage := t.TempDir()
	arc := write(map[string]string{"ffmpeg": strings.Repeat("x", 100)})
	if _, err := extractZipAllowlist(arc, stage, map[string]string{"ffmpeg": "ffmpeg"}); err == nil {
		t.Fatal("per-file oversize must be rejected on actual bytes")
	}
	if _, err := os.Stat(filepath.Join(stage, "ffmpeg")); !os.IsNotExist(err) {
		t.Error("partial oversize file must be cleaned up")
	}
	// Total: two 8-byte files, per-file cap 10, total cap 10.
	maxExtractFileBytes, maxExtractBytes = 10, 10
	stage = t.TempDir()
	arc = write(map[string]string{"a": "12345678", "b": "12345678"})
	if _, err := extractZipAllowlist(arc, stage,
		map[string]string{"a": "a", "b": "b"}); err == nil {
		t.Fatal("total oversize must be rejected on actual bytes")
	}
	// Entries cap.
	maxExtractFileBytes, maxExtractBytes, maxZipEntries = 1<<20, 1<<20, 1
	arc = write(map[string]string{"a": "1", "b": "2"})
	if _, err := extractZipAllowlist(arc, t.TempDir(),
		map[string]string{"a": "a"}); err == nil {
		t.Fatal("entry-count cap must be enforced")
	}
	// Permissions: LICENSE 0644, known executable 0755.
	maxZipEntries = oldEntries
	stage = t.TempDir()
	arc = write(map[string]string{"LICENSE": "gpl", "bin/ffmpeg": "bin", "notes.txt": "hi"})
	files, err := extractZipAllowlist(arc, stage, map[string]string{
		"LICENSE": "LICENSE", "bin/ffmpeg": "ffmpeg", "notes.txt": "notes.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 {
		t.Fatalf("files=%v", files)
	}
	if runtime.GOOS != "windows" {
		for name, want := range map[string]os.FileMode{
			"LICENSE": 0o644, "ffmpeg": 0o755, "notes.txt": 0o644} {
			fi, err := os.Stat(filepath.Join(stage, name))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != want {
				t.Errorf("%s perm=%o want %o", name, fi.Mode().Perm(), want)
			}
		}
	}
}

// M-01: smoke target is the component executable, never LICENSE.
func TestPickSmokeExecutable(t *testing.T) {
	cases := []struct {
		id    string
		files []string
		want  string
	}{
		{"ffmpeg", []string{"LICENSE", "ffmpeg.exe", "ffprobe.exe"}, "ffmpeg.exe"},
		{"ffmpeg", []string{"LICENSE", "ffprobe", "ffmpeg"}, "ffmpeg"},
		{"aria2c", []string{"LICENSE", "aria2c.exe"}, "aria2c.exe"},
		{"aria2c", []string{"ffmpeg", "aria2c"}, "aria2c"},
	}
	for _, c := range cases {
		got, err := pickSmokeExecutable(c.id, c.files)
		if err != nil || got != c.want {
			t.Errorf("pick(%s,%v)=%q,%v want %q", c.id, c.files, got, err, c.want)
		}
	}
	if _, err := pickSmokeExecutable("ffmpeg", []string{"LICENSE", "readme.txt"}); err == nil {
		t.Error("no executable must be an explicit error")
	}
	if _, err := pickSmokeExecutable("ffmpeg", nil); err == nil {
		t.Error("empty file list must be an explicit error, not a panic")
	}
}

// I-04: hostile version segments must not overflow-wrap.
func TestCompareHugeSegments(t *testing.T) {
	if Compare("99999999999999999999.0", "2.0") <= 0 {
		t.Error("huge segment must clamp high, not wrap low")
	}
	if Compare("1.0-beta.99999999999999999999", "1.0-beta.2") <= 0 {
		t.Error("huge prerelease segment must clamp high")
	}
}
