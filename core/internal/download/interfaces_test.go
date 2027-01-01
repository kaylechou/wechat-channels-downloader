package download

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirAssetStoreResolve(t *testing.T) {
	root := t.TempDir()
	store := &DirAssetStore{Root: root}
	got, err := store.Resolve("视频-20270101.mp4")
	if err != nil || got != filepath.Join(root, "视频-20270101.mp4") {
		t.Fatalf("resolve %q %v", got, err)
	}
	if got, err := store.Resolve("sub/dir/a.mp4"); err != nil ||
		!strings.HasPrefix(got, root+string(filepath.Separator)) {
		t.Fatalf("subdir resolve %q %v", got, err)
	}
	for _, bad := range []string{
		"", ".", "..", "../evil.mp4", "a/../../evil.mp4",
		"/etc/passwd", `C:\Windows\evil.mp4`, `..\evil.mp4`,
		`sub\evil.mp4`, "a\x00b.mp4",
	} {
		if _, err := store.Resolve(bad); err == nil {
			t.Errorf("Resolve(%q) must be refused", bad)
		}
	}
	if _, err := (&DirAssetStore{}).Resolve("a.mp4"); err == nil {
		t.Error("empty root must be refused")
	}
}

// A symlink planted inside the save dir must not redirect resolution
// outside it.
func TestDirAssetStoreSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	store := &DirAssetStore{Root: root}
	if _, err := store.Resolve("link/evil.mp4"); err == nil {
		t.Fatal("symlink escape must be refused")
	}
	if _, err := store.Resolve("link"); err == nil {
		t.Fatal("resolving the symlink itself must be refused")
	}
}

func TestDirAssetStoreUsageAndQuota(t *testing.T) {
	root := filepath.Join(t.TempDir(), "save")
	store := &DirAssetStore{Root: root, QuotaBytes: 100}
	if used, err := store.Usage(); err != nil || used != 0 {
		t.Fatalf("missing root usage %d %v", used, err)
	}
	os.MkdirAll(filepath.Join(root, "sub"), 0o755)
	os.WriteFile(filepath.Join(root, "a.mp4"), make([]byte, 60), 0o644)
	os.WriteFile(filepath.Join(root, "sub", "b.mp4"), make([]byte, 30), 0o644)
	if used, err := store.Usage(); err != nil || used != 90 {
		t.Fatalf("usage %d %v want 90", used, err)
	}
	if err := store.CheckQuota(10); err != nil {
		t.Fatalf("exactly-at-quota must pass: %v", err)
	}
	if err := store.CheckQuota(11); err == nil {
		t.Fatal("over-quota must be refused")
	}
	if err := store.CheckQuota(-1); err == nil {
		t.Fatal("negative size must be refused")
	}
	// Huge addBytes must not overflow past the check.
	if err := store.CheckQuota(1<<63 - 1); err == nil {
		t.Fatal("overflow-sized add must be refused")
	}
	unlimited := &DirAssetStore{Root: root}
	if err := unlimited.CheckQuota(1 << 40); err != nil {
		t.Fatalf("quota 0 = unlimited: %v", err)
	}
}
