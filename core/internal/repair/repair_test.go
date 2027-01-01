package repair

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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
