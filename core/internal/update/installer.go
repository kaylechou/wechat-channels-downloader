package update

// Generic component installer: the in-app update flow for executable
// components (FFmpeg, aria2c, ...), fixing the audit findings on the old
// FFmpeg updater (same-origin hash, no size cap, execute-before-verify
// risk, no real rollback):
//
//   查版 (manifest) -> 下载 (mirrors, capped) -> sha256 校验 (manifest
//   trust anchor) -> 安全解压 (allowlist only) -> 冒烟 (-version, after
//   verification, before swap) -> 原子替换 (dir rename) -> 失败回滚
//   (previous dir kept as .bak until the new one passes, then removed
//   on the next successful update).
//
// Nothing downloaded is executed before its archive hash matches the
// manifest. The live component directory is never modified in place.

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// InstallResult reports what was installed, for UI/status display.
type InstallResult struct {
	ComponentID string
	Version     string
	Dir         string
	Files       []string
	SmokeOutput string
}

// InstallComponent downloads and installs one component asset into
// installRoot/<component-id>/, atomically replacing any previous install.
func InstallComponent(ctx context.Context, comp *Component, asset *ComponentAsset, installRoot string) (*InstallResult, error) {
	if comp == nil || asset == nil {
		return nil, fmt.Errorf("组件或资产为空")
	}
	if err := asset.Validate(); err != nil {
		return nil, err
	}
	if asset.Archive != "zip" && asset.Archive != "raw" {
		return nil, fmt.Errorf("归档类型 %s 暂不支持工具内安装（打包脚本处理）", asset.Archive)
	}
	if err := os.MkdirAll(installRoot, 0o755); err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp(installRoot, ".install-"+comp.ID+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	archivePath := filepath.Join(work, "archive")
	maxBytes := asset.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if err := DownloadVerified(ctx, asset.URLs, archivePath, asset.SHA256, maxBytes); err != nil {
		return nil, err
	}

	// Hash verified above; only now may bytes be unpacked or executed.
	stage := filepath.Join(work, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return nil, err
	}
	var files []string
	switch asset.Archive {
	case "zip":
		files, err = extractZipAllowlist(archivePath, stage, asset.Extract)
	case "raw":
		files, err = installRaw(archivePath, stage, asset.Extract)
	}
	if err != nil {
		return nil, err
	}

	smokeOut := ""
	if len(asset.SmokeArgs) > 0 {
		exe := filepath.Join(stage, filepath.FromSlash(files[0]))
		smokeOut, err = runSmoke(ctx, exe, asset.SmokeArgs)
		if err != nil {
			return nil, fmt.Errorf("新组件冒烟失败，已保留旧版: %w", err)
		}
		if asset.SmokeContains != "" && !strings.Contains(smokeOut, asset.SmokeContains) {
			return nil, fmt.Errorf("新组件版本不符（期望含 %q），已保留旧版", asset.SmokeContains)
		}
	}

	dest := filepath.Join(installRoot, comp.ID)
	bak := dest + ".bak"
	os.RemoveAll(bak)
	hadOld := false
	if _, err := os.Stat(dest); err == nil {
		if err := os.Rename(dest, bak); err != nil {
			return nil, fmt.Errorf("备份旧组件失败: %w", err)
		}
		hadOld = true
	}
	if err := os.Rename(stage, dest); err != nil {
		if hadOld {
			os.Rename(bak, dest) // rollback
		}
		return nil, fmt.Errorf("替换组件失败，已回滚: %w", err)
	}
	// Keep .bak until the next successful update replaces it, so a bad
	// build that passed smoke can still be rolled back by RollbackComponent.
	return &InstallResult{
		ComponentID: comp.ID, Version: comp.Version, Dir: dest,
		Files: files, SmokeOutput: smokeOut,
	}, nil
}

// RollbackComponent restores installRoot/<id>.bak over the current install.
func RollbackComponent(installRoot, id string) error {
	dest := filepath.Join(installRoot, id)
	bak := dest + ".bak"
	if _, err := os.Stat(bak); err != nil {
		return fmt.Errorf("没有可回滚的旧版本")
	}
	broken := dest + ".broken"
	os.RemoveAll(broken)
	if _, err := os.Stat(dest); err == nil {
		if err := os.Rename(dest, broken); err != nil {
			return err
		}
	}
	if err := os.Rename(bak, dest); err != nil {
		os.Rename(broken, dest)
		return err
	}
	os.RemoveAll(broken)
	return nil
}

const (
	maxZipEntries   = 512
	maxExtractBytes = 1 << 30 // 1 GiB total extracted, zip-bomb guard
)

// extractZipAllowlist extracts only the members named in extract
// (member -> relative dest). Path traversal, absolute paths, symlinks and
// oversize content are rejected; unlisted members are never written.
func extractZipAllowlist(archivePath, stage string, extract map[string]string) ([]string, error) {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, fmt.Errorf("归档不是有效 zip: %w", err)
	}
	defer r.Close()
	if len(r.File) > maxZipEntries {
		return nil, fmt.Errorf("归档条目过多")
	}
	var total int64
	found := map[string]bool{}
	var files []string
	for _, f := range r.File {
		destRel, ok := extract[f.Name]
		if !ok {
			continue
		}
		if f.FileInfo().Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("归档含符号链接，拒绝: %s", f.Name)
		}
		if f.UncompressedSize64 > maxExtractBytes {
			return nil, fmt.Errorf("归档成员过大: %s", f.Name)
		}
		total += int64(f.UncompressedSize64)
		if total > maxExtractBytes {
			return nil, fmt.Errorf("归档解压总量超过上限")
		}
		dest := filepath.Join(stage, filepath.FromSlash(destRel))
		if !strings.HasPrefix(dest, filepath.Clean(stage)+string(os.PathSeparator)) {
			return nil, fmt.Errorf("提取路径越界: %s", destRel)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			rc.Close()
			return nil, err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, maxExtractBytes+1))
		rc.Close()
		closeErr := out.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		found[f.Name] = true
		files = append(files, destRel)
	}
	for member := range extract {
		if !found[member] {
			return nil, fmt.Errorf("归档缺少必需文件: %s", member)
		}
	}
	sort.Strings(files)
	return files, nil
}

func installRaw(archivePath, stage string, extract map[string]string) ([]string, error) {
	if len(extract) != 1 {
		return nil, fmt.Errorf("raw 资产必须恰好映射一个文件")
	}
	for _, destRel := range extract {
		dest := filepath.Join(stage, filepath.FromSlash(destRel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(archivePath)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(dest, data, 0o755); err != nil {
			return nil, err
		}
		return []string{destRel}, nil
	}
	return nil, fmt.Errorf("raw 资产映射为空")
}

func runSmoke(ctx context.Context, exe string, args []string) (string, error) {
	smokeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(smokeCtx, exe, args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if len(text) > 2000 {
		text = text[:2000]
	}
	if err != nil {
		return text, fmt.Errorf("%s %v: %w (%s)", filepath.Base(exe), args, err, text)
	}
	return text, nil
}
