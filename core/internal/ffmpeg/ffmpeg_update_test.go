package ffmpeg

import (
	"context"
	"strings"
	"testing"

	"wcd/internal/update"
)

func TestParseVersion(t *testing.T) {
	cases := map[string]string{
		"ffmpeg version 9.1-essentials_build-www.gyan.dev Copyright": "9.1",
		"ffmpeg version 9.0.2-tessus https://evermeet.cx/ffmpeg/":    "9.0.2",
		"ffmpeg version N-130530-g49ceb9b0252":                       "N",
		"garbage":                                                    "",
	}
	for in, want := range cases {
		if got := ParseVersion(in); got != want {
			t.Errorf("ParseVersion(%q)=%q want %q", in, got, want)
		}
	}
}

func TestUpdateComponentRefusesDowngrade(t *testing.T) {
	m := &update.Manifest{SchemaVersion: 1, Components: []update.Component{{
		ID: "ffmpeg", Version: "9.0", DefaultPolicy: update.PolicyNotify,
		Assets: []update.ComponentAsset{{
			Platform: "windows", Arch: "amd64",
			URLs:   []string{"https://example.com/f.zip"},
			SHA256: strings.Repeat("b", 64), Archive: "zip",
			Extract: map[string]string{"ffmpeg.exe": "ffmpeg.exe"},
		}},
	}}}
	// On non-windows test hosts AssetFor misses first; either error is a
	// refusal, but it must never attempt a download of an older version.
	_, err := UpdateComponent(context.Background(), m, t.TempDir(), "9.1", false)
	if err == nil {
		t.Fatal("downgrade / missing asset must be refused")
	}
}

func TestDefaultManifestURL(t *testing.T) {
	want := "https://github.com/kaylechou/wechat-channels-downloader/releases/latest/download/components-manifest.json"
	if DefaultManifestURL != want {
		t.Fatalf("DefaultManifestURL=%q want %q", DefaultManifestURL, want)
	}
}

// componentsManifest mirrors the shape tools/make_manifest.py publishes
// with each GitHub Release (ffmpeg asset only for windows/amd64 while
// the Mac builds are pending-pin).
func componentsManifest(sha string) string {
	return `{
  "schema_version": 1,
  "generated_at": "2027-01-01T00:00:00Z",
  "components": [
    {"id": "app", "name": "微信视频号下载助手", "version": "0.1.1",
     "default_policy": "notify",
     "assets": [{"platform": "windows", "arch": "amd64",
       "urls": ["https://github.com/kaylechou/wechat-channels-downloader/releases/download/v0.1.1/WCD-Setup-0.1.1.exe"],
       "sha256": "` + sha + `", "size_bytes": 123, "archive": "raw",
       "extract": {"WCD-Setup-0.1.1.exe": "WCD-Setup-0.1.1.exe"}}]},
    {"id": "ffmpeg", "name": "FFmpeg + FFprobe", "version": "9.1",
     "license": "GPL-3.0-or-later", "homepage": "https://ffmpeg.org/",
     "optional": false, "default_policy": "notify",
     "assets": [{"platform": "windows", "arch": "amd64",
       "urls": ["https://www.gyan.dev/ffmpeg/builds/packages/ffmpeg-9.1-essentials_build.zip",
                "https://mirror.example.com/ffmpeg-9.1.zip"],
       "sha256": "` + sha + `", "size_bytes": 119467219, "archive": "zip",
       "extract": {"ffmpeg-9.1-essentials_build/bin/ffmpeg.exe": "ffmpeg/ffmpeg.exe"},
       "smoke_args": ["-version"]}]},
    {"id": "rules", "name": "捕获规则", "version": "1",
     "default_policy": "auto", "assets": []},
    {"id": "qt-runtime", "name": "Qt 运行时（随应用）", "version": "bundled",
     "default_policy": "off", "bundled_with_app": true, "assets": []}
  ]
}`
}

func TestParseUpdateManifestComponents(t *testing.T) {
	sha := strings.Repeat("b", 64)
	info, err := parseUpdateManifest([]byte(componentsManifest(sha)), "windows", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != "9.1" || info.SHA256 != sha ||
		info.URL != "https://www.gyan.dev/ffmpeg/builds/packages/ffmpeg-9.1-essentials_build.zip" {
		t.Fatalf("components manifest info wrong (first/authoritative URL must win): %+v", info)
	}
	// No asset for this platform/arch: error, and it names the manifest
	// version so the UI can still show what the latest is.
	if _, err := parseUpdateManifest([]byte(componentsManifest(sha)), "darwin", "arm64"); err == nil ||
		!strings.Contains(err.Error(), "9.1") || !strings.Contains(err.Error(), "darwin/arm64") {
		t.Fatalf("missing platform asset must error with version: %v", err)
	}
}

func TestParseUpdateManifestLegacy(t *testing.T) {
	sha := strings.Repeat("a", 64)
	info, err := parseUpdateManifest([]byte(
		`{"version":"9.2","url":"https://example.com/ffmpeg","sha256":"`+sha+`"}`),
		"windows", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != "9.2" || info.URL != "https://example.com/ffmpeg" || info.SHA256 != sha {
		t.Fatalf("legacy manifest info wrong: %+v", info)
	}
}

func TestParseUpdateManifestRejects(t *testing.T) {
	sha := strings.Repeat("c", 64)
	cases := map[string]string{
		"unknown top field":       `{"version":"9.2","url":"https://example.com/f","sha256":"` + sha + `","bogus":1}`,
		"unknown component field": `{"schema_version":1,"components":[{"id":"ffmpeg","version":"9.1","default_policy":"notify","bogus":1,"assets":[]}]}`,
		"no ffmpeg component":     `{"schema_version":1,"components":[{"id":"rules","version":"1","default_policy":"auto","assets":[]}]}`,
		"mixed formats": `{"version":"9.2","url":"https://example.com/f","sha256":"` + sha +
			`","components":[{"id":"ffmpeg","version":"9.1","default_policy":"notify","assets":[]}]}`,
		"bad asset sha":      `{"schema_version":1,"components":[{"id":"ffmpeg","version":"9.1","default_policy":"notify","assets":[{"platform":"windows","arch":"amd64","urls":["https://example.com/f.zip"],"sha256":"xyz","archive":"zip","extract":{}}]}]}`,
		"asset without urls": `{"schema_version":1,"components":[{"id":"ffmpeg","version":"9.1","default_policy":"notify","assets":[{"platform":"windows","arch":"amd64","urls":[],"sha256":"` + sha + `","archive":"zip","extract":{}}]}]}`,
		"http asset url":     `{"schema_version":1,"components":[{"id":"ffmpeg","version":"9.1","default_policy":"notify","assets":[{"platform":"windows","arch":"amd64","urls":["http://example.com/f.zip"],"sha256":"` + sha + `","archive":"zip","extract":{}}]}]}`,
		"trailing garbage":   `{"version":"9.2","url":"https://example.com/f","sha256":"` + sha + `"} extra`,
		"empty":              `{}`,
	}
	for name, body := range cases {
		if _, err := parseUpdateManifest([]byte(body), "windows", "amd64"); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}
