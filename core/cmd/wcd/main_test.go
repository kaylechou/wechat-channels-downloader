package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wcd/internal/cert"
	"wcd/internal/ffmpeg"
)

func TestValidateTokenMinLength(t *testing.T) {
	if _, err := validateToken("short", "WCD_TOKEN"); err == nil {
		t.Fatal("short WCD_TOKEN must be rejected")
	}
	if _, err := validateToken(strings.Repeat("x", 15), "stdin"); err == nil {
		t.Fatal("15-char token must be rejected")
	}
	got, err := validateToken("  "+strings.Repeat("x", 16)+"  ", "WCD_TOKEN")
	if err != nil || len(got) != 16 {
		t.Fatalf("16-char token must pass trimmed: %q %v", got, err)
	}
}

func TestWriteTokenFileExclusiveAndCleanup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "api-token")
	if err := writeTokenFile(path, "token-aaaaaaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 && fi.Mode().Perm() != 0o666 {
		t.Fatalf("token file mode %v", fi.Mode())
	}
	// Stale regular file is replaced (previous run), still O_EXCL-created.
	if err := writeTokenFile(path, "token-bbbbbbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if strings.TrimSpace(string(b)) != "token-bbbbbbbbbbbbbbbb" {
		t.Fatalf("stale token not replaced: %q", b)
	}
	// Cleanup removes only our own token, not a successor's.
	removeTokenFileIfOurs(path, "token-aaaaaaaaaaaaaaaa")
	if _, err := os.Stat(path); err != nil {
		t.Fatal("cleanup must not delete another instance's token file")
	}
	removeTokenFileIfOurs(path, "token-bbbbbbbbbbbbbbbb")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("cleanup must delete our token file at exit")
	}
	// Symlink is refused, target untouched.
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("keep"), 0o644)
	link := filepath.Join(dir, "link-token")
	if err := os.Symlink(target, link); err == nil {
		if err := writeTokenFile(link, "token-cccccccccccccccc"); err == nil {
			t.Fatal("symlink token path must be refused")
		}
		if b, _ := os.ReadFile(target); string(b) != "keep" {
			t.Fatal("symlink target was overwritten")
		}
	}
}

func TestParseCAArgs(t *testing.T) {
	cases := []struct {
		args       []string
		wantAction string
		wantSystem bool
		wantErr    bool
	}{
		{[]string{"ensure"}, "ensure", false, false},
		{[]string{"remove"}, "remove", true, false}, // default: revoke trust
		{[]string{"remove", "--system"}, "remove", true, false},
		{[]string{"remove", "--files-only"}, "remove", false, false},
		{[]string{"uninstall"}, "uninstall", true, false},
		{[]string{"uninstall", "--files-only"}, "", false, true},
		{[]string{"bogus"}, "", false, true},
		{[]string{"remove", "--bogus"}, "", false, true},
		{nil, "", false, true},
	}
	for _, c := range cases {
		action, _, system, err := parseCAArgs(c.args)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseCAArgs(%v) must error", c.args)
			}
			continue
		}
		if err != nil || action != c.wantAction || system != c.wantSystem {
			t.Errorf("parseCAArgs(%v) = %q,%v,%v", c.args, action, system, err)
		}
	}
	if _, dir, _, err := parseCAArgs([]string{"remove", "--ca-dir", "/tmp/x"}); err != nil || dir != "/tmp/x" {
		t.Fatalf("--ca-dir: %q %v", dir, err)
	}
}

func TestRemoveCATrustAndFilesFilesOnly(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")
	if _, err := cert.EnsureCA(caDir); err != nil {
		t.Fatal(err)
	}
	if err := removeCATrustAndFiles(caDir, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(caDir, "ca.crt")); !os.IsNotExist(err) {
		t.Fatal("files-only remove must delete ca.crt")
	}
	// Idempotent: removing again (no files, no trust) succeeds on this
	// OS (unsupported/no leftover) rather than generating a fresh CA.
	if err := removeCATrustAndFiles(caDir, true); err != nil {
		t.Fatalf("idempotent remove: %v", err)
	}
	if _, err := os.Stat(filepath.Join(caDir, "ca.crt")); !os.IsNotExist(err) {
		t.Fatal("remove must not regenerate a CA")
	}
}

func TestCandidateDataDirsDeduped(t *testing.T) {
	dirs := candidateDataDirs()
	seen := map[string]bool{}
	for _, d := range dirs {
		if d == "" || seen[d] {
			t.Fatalf("candidate dirs not deduped: %v", dirs)
		}
		seen[d] = true
	}
	if len(dirs) == 0 {
		t.Fatal("at least the default data dir must be a candidate")
	}
}

func TestParseRestoreAllArgs(t *testing.T) {
	dirs, err := parseRestoreAllArgs([]string{"--restore-all"})
	if err != nil || len(dirs) != 0 {
		t.Fatalf("bare --restore-all: %v %v", dirs, err)
	}
	dirs, err = parseRestoreAllArgs([]string{"restore-all", "--data-dir", "/tmp/a", "--data-dir", "/tmp/b"})
	if err != nil || len(dirs) != 2 {
		t.Fatalf("--data-dir repeatable: %v %v", dirs, err)
	}
	for _, bad := range [][]string{
		{"--restore-all", "--bogus"},
		{"--restore-all", "--data-dir"},
		{"patch"},
		nil,
	} {
		if _, err := parseRestoreAllArgs(bad); err == nil {
			t.Errorf("parseRestoreAllArgs(%v) must error", bad)
		}
	}
}

// restore-all proxy step: no residue = untouched success (never blind-
// clears a user proxy); corrupt state without backup = visible failure
// with the residue retained for manual repair.
func TestRestoreProxyDirsIdempotentAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	failures, acted := restoreProxyDirs([]string{dir})
	if len(failures) != 0 || acted {
		t.Fatalf("clean dir must be untouched: failures=%v acted=%v", failures, acted)
	}
	// Second run still clean (idempotent).
	failures, acted = restoreProxyDirs([]string{dir})
	if len(failures) != 0 || acted {
		t.Fatalf("idempotent rerun: failures=%v acted=%v", failures, acted)
	}
	os.WriteFile(filepath.Join(dir, "runtime-state.json"), []byte("{corrupt"), 0o600)
	failures, acted = restoreProxyDirs([]string{dir})
	if len(failures) != 1 || !acted {
		t.Fatalf("corrupt residue must fail visibly: failures=%v acted=%v", failures, acted)
	}
	if _, err := os.Stat(filepath.Join(dir, "runtime-state.json")); err != nil {
		t.Fatal("corrupt state must be retained, not silently deleted")
	}
}

func TestFFmpegManifestURLDefaultAndEnvOverride(t *testing.T) {
	t.Setenv("WCD_FFMPEG_MANIFEST", "")
	if got := ffmpegManifestURL(); got != ffmpeg.DefaultManifestURL {
		t.Fatalf("unset env must default to release manifest: %q", got)
	}
	t.Setenv("WCD_FFMPEG_MANIFEST", "https://example.com/custom.json")
	if got := ffmpegManifestURL(); got != "https://example.com/custom.json" {
		t.Fatalf("env override must win: %q", got)
	}
}
