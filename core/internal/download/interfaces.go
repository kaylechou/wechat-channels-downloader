package download

// AssetStore / Downloader domain interfaces (second review, §2.2).
// Downloader is the surface orchestration needs from Manager;
// AssetStore owns save-directory path safety and quota accounting so
// callers never join user-influenced names onto the save dir by hand.

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"wcd/internal/capture"
)

// Downloader queues media downloads and reports task state.
type Downloader interface {
	ValidateURL(raw string) error
	Enqueue(ctx context.Context, item capture.Item, mode Mode) *Task
	Tasks() []Task
}

var _ Downloader = (*Manager)(nil)

// AssetStore resolves names inside one save root, refusing anything
// that would escape it, and accounts disk usage against a quota.
type AssetStore interface {
	// Resolve maps a relative asset name to an absolute path inside
	// the root, or errors on absolute/traversal/symlink escapes.
	Resolve(name string) (string, error)
	// Usage sums regular-file bytes under the root (symlinks are not
	// followed or counted).
	Usage() (int64, error)
	// CheckQuota errors if adding addBytes would exceed the quota
	// (quota <= 0 means unlimited).
	CheckQuota(addBytes int64) error
}

// DirAssetStore is the filesystem AssetStore adapter.
type DirAssetStore struct {
	Root       string
	QuotaBytes int64
}

var _ AssetStore = (*DirAssetStore)(nil)

func (s *DirAssetStore) Resolve(name string) (string, error) {
	if s.Root == "" {
		return "", fmt.Errorf("保存目录为空")
	}
	if name == "" || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("资产名不合法: %q", name)
	}
	// Reject Windows separators/drive forms on every OS: a name that
	// is inert on Linux must not become a traversal on Windows.
	if strings.Contains(name, `\`) || strings.HasPrefix(name, "/") || filepath.IsAbs(name) || filepath.VolumeName(name) != "" ||
		(len(name) >= 2 && name[1] == ':' && (name[0] >= 'a' && name[0] <= 'z' || name[0] >= 'A' && name[0] <= 'Z')) {
		return "", fmt.Errorf("资产名必须是相对路径: %q", name)
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("资产名越出保存目录: %q", name)
	}
	root, err := filepath.Abs(s.Root)
	if err != nil {
		return "", err
	}
	dest := filepath.Join(root, clean)
	if dest != root && !strings.HasPrefix(dest, root+string(filepath.Separator)) {
		return "", fmt.Errorf("资产名越出保存目录: %q", name)
	}
	// Symlink guard: the deepest existing ancestor of dest must still
	// resolve inside the (symlink-resolved) root, so a planted link
	// inside the save dir cannot redirect writes outside it.
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		realRoot = root // root may not exist yet; lexical check above stands
	}
	ancestor := dest
	for {
		if _, err := os.Lstat(ancestor); err == nil {
			break
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			break
		}
		ancestor = parent
	}
	if realAncestor, err := filepath.EvalSymlinks(ancestor); err == nil {
		if realAncestor != realRoot && !strings.HasPrefix(realAncestor, realRoot+string(filepath.Separator)) {
			return "", fmt.Errorf("资产路径经符号链接越出保存目录: %q", name)
		}
	}
	return dest, nil
}

func (s *DirAssetStore) Usage() (int64, error) {
	if s.Root == "" {
		return 0, fmt.Errorf("保存目录为空")
	}
	var total int64
	err := filepath.WalkDir(s.Root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == s.Root {
				return nil // no save dir yet = no usage
			}
			return err
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	return total, err
}

func (s *DirAssetStore) CheckQuota(addBytes int64) error {
	if addBytes < 0 {
		return fmt.Errorf("资产大小不合法: %d", addBytes)
	}
	if s.QuotaBytes <= 0 {
		return nil
	}
	used, err := s.Usage()
	if err != nil {
		return err
	}
	// Compare as addBytes > quota-used so a huge addBytes cannot
	// overflow the sum past the check.
	if addBytes > s.QuotaBytes-used {
		return fmt.Errorf("保存目录配额不足（已用 %d + 新增 %d > 上限 %d 字节）", used, addBytes, s.QuotaBytes)
	}
	return nil
}
