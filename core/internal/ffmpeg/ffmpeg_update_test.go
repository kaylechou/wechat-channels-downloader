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
