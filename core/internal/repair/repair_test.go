package repair

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPatchRestore(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "engineConfig.json")
	orig := []byte(`{"featureSwitch":{"handleFinder":true,"other":1},"x":2}`)
	os.WriteFile(p, orig, 0o600)
	rec, err := Patch(p)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := CurrentValue(p)
	if v == nil || *v {
		t.Fatalf("expected false, got %v", v)
	}
	if err := Restore(rec); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if string(got) != string(orig) {
		t.Fatalf("restore mismatch: %s", got)
	}
}

func TestPatchRefusesNullAndBadShapes(t *testing.T) {
	for name, content := range map[string]string{
		"null":      `null`,
		"array":     `[1,2]`,
		"scalar":    `42`,
		"fs-null":   `{"featureSwitch":null}`,
		"fs-string": `{"featureSwitch":"x"}`,
		"hf-string": `{"featureSwitch":{"handleFinder":"yes"}}`,
		"invalid":   `{oops`,
		"trailing":  `{"featureSwitch":{}} extra`,
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, "engineConfig.json")
		os.WriteFile(p, []byte(content), 0o600)
		if _, err := Patch(p); err == nil {
			t.Errorf("%s: Patch must refuse", name)
		}
		got, _ := os.ReadFile(p)
		if string(got) != content {
			t.Errorf("%s: config modified on refusal: %s", name, got)
		}
		if _, err := CurrentValue(p); name == "null" && err == nil {
			t.Errorf("null config CurrentValue must error, not panic/nil")
		}
	}
}

func TestPatchBackupNeverOverwrittenAndPrecisionKept(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "engineConfig.json")
	orig := []byte(`{"featureSwitch":{"handleFinder":true},"big":18446744073709551615,"html":"<a>&"}`)
	os.WriteFile(p, orig, 0o640)
	rec1, err := Patch(p)
	if err != nil {
		t.Fatal(err)
	}
	rec2, err := Patch(p) // immediate second patch, same second
	if err != nil {
		t.Fatal(err)
	}
	if rec1.BackupPath == rec2.BackupPath {
		t.Fatal("second backup overwrote the first")
	}
	b1, _ := os.ReadFile(rec1.BackupPath)
	if string(b1) != string(orig) {
		t.Fatalf("original backup lost: %s", b1)
	}
	if rec1.BackupSHA256 == "" {
		t.Fatal("backup hash not recorded")
	}
	patched, _ := os.ReadFile(p)
	if !strings.Contains(string(patched), "18446744073709551615") {
		t.Fatalf("big integer precision lost: %s", patched)
	}
	if strings.Contains(string(patched), `\u003c`) {
		t.Fatalf("HTML escaping mangled strings: %s", patched)
	}
	// Mode preservation is exact off Windows; Windows has no Unix mode
	// bits (0640 input already reports 0666 there, ACL-governed).
	wantMode := os.FileMode(0o640)
	if runtime.GOOS == "windows" {
		wantMode = 0o666
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != wantMode {
		t.Fatalf("config mode not preserved: %v want %v", fi.Mode(), wantMode)
	}
	// Restore from the first backup returns the exact original.
	if err := Restore(rec1); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if string(got) != string(orig) {
		t.Fatalf("restore mismatch: %s", got)
	}
}

func TestRestoreVerifiesBackup(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "engineConfig.json")
	os.WriteFile(p, []byte(`{"featureSwitch":{"handleFinder":true}}`), 0o600)
	rec, err := Patch(p)
	if err != nil {
		t.Fatal(err)
	}
	patched, _ := os.ReadFile(p)
	// Tampered backup (hash mismatch) refused, config untouched.
	os.WriteFile(rec.BackupPath, []byte(`{"evil":1}`), 0o600)
	if err := Restore(rec); err == nil {
		t.Fatal("tampered backup must be refused")
	}
	// Arbitrary file as backup (no hash, wrong naming) refused.
	arb := filepath.Join(dir, "random.json")
	os.WriteFile(arb, []byte(`{"x":1}`), 0o600)
	if err := Restore(&Record{ConfigPath: p, BackupPath: arb}); err == nil {
		t.Fatal("arbitrary-file restore must be refused")
	}
	// Non-JSON backup with right naming refused.
	bad := p + ".wcd-backup-manual"
	os.WriteFile(bad, []byte(`not json`), 0o600)
	if err := Restore(&Record{ConfigPath: p, BackupPath: bad}); err == nil {
		t.Fatal("non-JSON backup must be refused")
	}
	if err := Restore(nil); err == nil {
		t.Fatal("nil record must error, not panic")
	}
	got, _ := os.ReadFile(p)
	if string(got) != string(patched) {
		t.Fatal("config modified by refused restores")
	}
}

func writeEngineConfig(t *testing.T, path, content string, mod time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

func TestFindEngineConfigNewClientTrees(t *testing.T) {
	base := t.TempDir()
	now := time.Now()
	// Weixin 4.x shape: Documents/xwechat_files/all_users/config/.
	xwechat := filepath.Join(base, "Documents", "xwechat_files",
		"all_users", "config", "engineConfig.json")
	writeEngineConfig(t, xwechat, `{"featureSwitch":{"handleFinder":true}}`, now)
	// Old 3.x tree also present but older: newest must win.
	old := filepath.Join(base, "AppData", "Tencent", "WeChat", "engineConfig.json")
	writeEngineConfig(t, old, `{"featureSwitch":{"handleFinder":false}}`,
		now.Add(-24*time.Hour))
	roots := []string{
		filepath.Join(base, "AppData", "Tencent", "WeChat"),
		filepath.Join(base, "Documents", "xwechat_files"),
	}
	if got := findEngineConfigIn(roots); got != xwechat {
		t.Fatalf("newest config must win: got %q want %q", got, xwechat)
	}
	// Touch the old tree newer: it becomes the answer (running
	// client's tree is the recently modified one).
	if err := os.Chtimes(old, now.Add(time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := findEngineConfigIn(roots); got != old {
		t.Fatalf("recently-modified old tree must win: got %q", got)
	}
}

func TestFindEngineConfigDepthAndSymlinks(t *testing.T) {
	base := t.TempDir()
	now := time.Now()
	// Depth 4 below root: out of bounds, must not be found.
	deep := filepath.Join(base, "root", "a", "b", "c", "d", "engineConfig.json")
	writeEngineConfig(t, deep, `{}`, now)
	if got := findEngineConfigIn([]string{filepath.Join(base, "root")}); got != "" {
		t.Fatalf("depth-4 config must not be found: %q", got)
	}
	// Depth 3: found.
	d3 := filepath.Join(base, "root", "a", "b", "c", "engineConfig.json")
	writeEngineConfig(t, d3, `{}`, now)
	if got := findEngineConfigIn([]string{filepath.Join(base, "root")}); got != d3 {
		t.Fatalf("depth-3 config: got %q want %q", got, d3)
	}
	// Symlinked config file and symlinked dir are never followed.
	linkRoot := filepath.Join(base, "linkroot")
	if err := os.MkdirAll(linkRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "elsewhere", "engineConfig.json")
	writeEngineConfig(t, target, `{}`, now.Add(time.Hour))
	if err := os.Symlink(target, filepath.Join(linkRoot, "engineConfig.json")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Dir(target), filepath.Join(linkRoot, "sub")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if got := findEngineConfigIn([]string{linkRoot}); got != "" {
		t.Fatalf("symlinked config must not be returned: %q", got)
	}
	// Cache trees are pruned even when newer.
	cacheCfg := filepath.Join(base, "cacheroot", "Cache", "engineConfig.json")
	writeEngineConfig(t, cacheCfg, `{}`, now.Add(2*time.Hour))
	if got := findEngineConfigIn([]string{filepath.Join(base, "cacheroot")}); got != "" {
		t.Fatalf("cache-tree config must be pruned: %q", got)
	}
}

func TestEngineConfigRootsCoverGenerations(t *testing.T) {
	appData := filepath.Join(t.TempDir(), "Roaming")
	localAppData := filepath.Join(t.TempDir(), "Local")
	t.Setenv("APPDATA", appData)
	t.Setenv("LOCALAPPDATA", localAppData)
	t.Setenv("OneDrive", "")
	roots := engineConfigRoots()
	joined := strings.Join(roots, "\n")
	for _, want := range []string{
		filepath.Join(appData, "Tencent", "WeChat"),
		filepath.Join(appData, "Tencent", "Weixin"),
		filepath.Join(appData, "Tencent", "xwechat"),
		filepath.Join(localAppData, "Tencent", "Weixin"),
		filepath.Join(localAppData, "Tencent", "xwechat"),
		filepath.Join("Documents", "WeChat Files"),
		filepath.Join("Documents", "xwechat_files"),
		filepath.Join("Documents", "Weixin Files"),
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("roots missing %q in %v", want, roots)
		}
	}
}
