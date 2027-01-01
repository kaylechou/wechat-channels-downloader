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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	// Point the default client at the test server's cert.
	old := http.DefaultClient
	http.DefaultClient = srv.Client()
	defer func() { http.DefaultClient = old }()

	root := t.TempDir()
	comp := &Component{ID: "ffmpeg", Version: "9.1", DefaultPolicy: PolicyNotify}
	asset := &ComponentAsset{
		Platform: "linux", Arch: "amd64",
		URLs:    []string{srv.URL + "/f.zip"},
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
	script := "#!/bin/sh\necho \"ffmpeg version 9.1-test\"\n"
	zipBytes, sum := makeZip(t, map[string]string{
		"bin/ffmpeg": script, "bin/ffprobe": script, "evil.sh": "rm -rf /",
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(zipBytes)
	}))
	defer srv.Close()
	old := http.DefaultClient
	http.DefaultClient = srv.Client()
	defer func() { http.DefaultClient = old }()

	root := t.TempDir()
	// Pre-existing old install.
	os.MkdirAll(filepath.Join(root, "ffmpeg"), 0o755)
	os.WriteFile(filepath.Join(root, "ffmpeg", "ffmpeg"), []byte("old"), 0o755)

	comp := &Component{ID: "ffmpeg", Version: "9.1", DefaultPolicy: PolicyNotify}
	asset := &ComponentAsset{
		Platform: "linux", Arch: "amd64",
		URLs: []string{srv.URL + "/f.zip"}, SHA256: sum, Archive: "zip",
		Extract:   map[string]string{"bin/ffmpeg": "ffmpeg", "bin/ffprobe": "ffprobe"},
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
	bak, _ := os.ReadFile(filepath.Join(root, "ffmpeg.bak", "ffmpeg"))
	if string(bak) != "old" {
		t.Error("previous install must be kept as .bak for rollback")
	}
	if err := RollbackComponent(root, "ffmpeg"); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	now, _ := os.ReadFile(filepath.Join(root, "ffmpeg", "ffmpeg"))
	if string(now) != "old" {
		t.Error("rollback must restore the old binary")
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
	old := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: &http.Transport{
		TLSClientConfig: bad.Client().Transport.(*http.Transport).TLSClientConfig,
	}}
	// Both test servers use different certs; use insecure via each client is
	// not possible with one DefaultClient, so test fallback with the good
	// server only plus a dead URL first.
	http.DefaultClient = okSrv.Client()
	defer func() { http.DefaultClient = old }()

	dest := filepath.Join(t.TempDir(), "c.bin")
	urls := []string{"https://127.0.0.1:1/dead", okSrv.URL + "/c.bin"}
	if err := DownloadVerified(context.Background(), urls, dest, want, 1<<20); err != nil {
		t.Fatalf("mirror fallback failed: %v", err)
	}
	// Oversize cap: 5-byte cap must reject the 15-byte body.
	dest2 := filepath.Join(t.TempDir(), "c2.bin")
	if err := DownloadVerified(context.Background(), []string{okSrv.URL + "/c.bin"}, dest2, want, 5); err == nil {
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
	m := Manifest{SchemaVersion: 1, GeneratedAt: "2027-01-01T00:00:00Z", Components: []Component{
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
