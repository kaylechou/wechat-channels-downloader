package diag

import (
	"os"
	"path/filepath"
	"runtime"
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
	// Export requests 0600; Windows reports 0666 for writable files
	// (no Unix mode bits, ACL-governed), so expect that there.
	wantMode := os.FileMode(0o600)
	if runtime.GOOS == "windows" {
		wantMode = 0o666
	}
	fi, _ := os.Stat(p1)
	if fi.Mode().Perm() != wantMode {
		t.Fatalf("diag file mode %v want %v", fi.Mode().Perm(), wantMode)
	}
}

// L-05: Windows home paths fold regardless of case or slash direction,
// in whole paths and inside free text; sibling names must not fold.
func TestFoldHomeWindowsCaseInsensitive(t *testing.T) {
	home := `C:\Users\Chou`
	cases := []struct{ in, want string }{
		{`C:\Users\Chou`, "~"},
		{`c:\users\chou\Videos\a.mp4`, `~\Videos\a.mp4`},
		{`C:/USERS/CHOU/Videos/a.mp4`, "~/Videos/a.mp4"},
		{`C:\Users\Chou2\a.mp4`, `C:\Users\Chou2\a.mp4`},
		{`D:\Users\Chou\a.mp4`, `D:\Users\Chou\a.mp4`},
		{`C:\Users\Other\a.mp4`, `C:\Users\Other\a.mp4`},
	}
	for _, c := range cases {
		if got := foldHome(c.in, home, true); got != c.want {
			t.Errorf("foldHome(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	text := `open c:/users/CHOU/Videos/a.mp4 failed; also C:\USERS\chou\b.mp4 and C:\Users\Chou2\c.mp4`
	want := `open ~/Videos/a.mp4 failed; also ~\b.mp4 and C:\Users\Chou2\c.mp4`
	if got := foldHomeInTextWith(text, home, true); got != want {
		t.Errorf("foldHomeInTextWith = %q, want %q", got, want)
	}
	if got := foldHomeInTextWith(`path "C:\Users\Chou" denied`, home, true); got != `path "~" denied` {
		t.Errorf("quoted home not folded: %q", got)
	}
	// POSIX stays case-sensitive.
	if got := foldHome("/home/Chou/a.mp4", "/home/chou", false); got != "/home/Chou/a.mp4" {
		t.Errorf("POSIX path folded case-insensitively: %q", got)
	}
	if got := foldHome("/home/chou/a.mp4", "/home/chou", false); got != "~/a.mp4" {
		t.Errorf("POSIX fold broken: %q", got)
	}
}
