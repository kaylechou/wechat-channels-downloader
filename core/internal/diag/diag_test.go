package diag

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wcd/internal/detect"
)

func TestExportUniqueAndRedacted(t *testing.T) {
	dir := t.TempDir()
	home, _ := os.UserHomeDir()
	rep := Report{
		AppVersion: "0.1.0",
		Env:        detect.Report{WeChatPath: filepath.Join(home, "WeChat.app")},
		Tasks: []TaskSummary{{
			ID: "t1", Status: "failed", Error: "open " + filepath.Join(home, "x.mp4") + " failed",
			OutFiles: []string{filepath.Join(home, "Videos", "a.mp4")},
		}},
	}
	p1, err := Export(dir, rep)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := Export(dir, rep)
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 {
		t.Fatal("same-second exports must not overwrite")
	}
	b, err := os.ReadFile(p1)
	if err != nil {
		t.Fatal(err)
	}
	if home != "" && strings.Contains(string(b), home) {
		t.Fatalf("home path not folded: %s", b)
	}
	if !strings.Contains(string(b), "~/") && !strings.Contains(string(b), "~"+string(filepath.Separator)) {
		t.Fatalf("expected folded ~/ paths: %s", b)
	}
	fi, _ := os.Stat(p1)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("diag file mode %v want 0600", fi.Mode().Perm())
	}
}
