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
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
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
	if !validComponentID(comp.ID) {
		return nil, fmt.Errorf("组件 id 不合法: %q", comp.ID)
	}
	if err := asset.Validate(); err != nil {
		return nil, err
	}
	if asset.Archive != "zip" && asset.Archive != "raw" {
		return nil, fmt.Errorf("归档类型 %s 暂不支持工具内安装（打包脚本处理）", asset.Archive)
	}
	for i := range asset.ExtraAssets {
		if a := asset.ExtraAssets[i].Archive; a != "zip" && a != "raw" {
			return nil, fmt.Errorf("附加归档类型 %s 暂不支持工具内安装（打包脚本处理）", a)
		}
	}
	if err := os.MkdirAll(installRoot, 0o755); err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp(installRoot, ".install-"+comp.ID+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	// Main archive plus any extra archives (Mac FFmpeg: ffmpeg and
	// ffprobe are separate zips). Every archive is hash-verified
	// before its bytes are unpacked; all extract into one stage dir,
	// and Validate has already rejected colliding destinations.
	type archiveSpec struct {
		urls     []string
		sha256   string
		maxBytes int64
		archive  string
		extract  map[string]string
	}
	specs := []archiveSpec{{asset.URLs, asset.SHA256, asset.MaxBytes,
		asset.Archive, asset.Extract}}
	for i := range asset.ExtraAssets {
		e := &asset.ExtraAssets[i]
		specs = append(specs, archiveSpec{e.URLs, e.SHA256, e.MaxBytes,
			e.Archive, e.Extract})
	}
	stage := filepath.Join(work, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return nil, err
	}
	var files []string
	for i, spec := range specs {
		archivePath := filepath.Join(work, fmt.Sprintf("archive-%d", i))
		maxBytes := spec.maxBytes
		if maxBytes <= 0 {
			maxBytes = DefaultMaxBytes
		}
		if err := DownloadVerified(ctx, spec.urls, archivePath, spec.sha256, maxBytes); err != nil {
			return nil, err
		}
		// Hash verified above; only now may bytes be unpacked.
		var got []string
		switch spec.archive {
		case "zip":
			got, err = extractZipAllowlist(archivePath, stage, spec.extract)
		case "raw":
			got, err = installRaw(archivePath, stage, spec.extract)
		}
		if err != nil {
			return nil, err
		}
		files = append(files, got...)
	}
	sort.Strings(files)

	smokeOut := ""
	if len(asset.SmokeArgs) > 0 {
		// Locate the component executable by name, never files[0]:
		// sorted order puts LICENSE before ffmpeg.exe, and smoke-
		// running a licence file fails every real install.
		exeRel, err := pickSmokeExecutable(comp.ID, files)
		if err != nil {
			return nil, err
		}
		exe := filepath.Join(stage, filepath.FromSlash(exeRel))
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
	if !validComponentID(id) {
		return fmt.Errorf("组件 id 不合法: %q", id)
	}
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

// Extraction limits. Vars (not consts) so tests can shrink them;
// production code never reassigns them.
var (
	maxZipEntries       = 512
	maxExtractFileBytes = int64(512 << 20) // per-file cap
	maxExtractBytes     = int64(1 << 30)   // total extracted, zip-bomb guard
)

// knownExecutables are component binary base names (without .exe) that
// get 0755 and are eligible as the smoke-test target.
var knownExecutables = []string{
	"ffmpeg", "ffprobe", "aria2c", "wcd", "wechatchannelsdownloader",
}

func isKnownExecutable(base string) bool {
	name := strings.ToLower(base)
	name = strings.TrimSuffix(name, ".exe")
	for _, k := range knownExecutables {
		if name == k {
			return true
		}
	}
	return false
}

func isDocFile(base string) bool {
	name := strings.ToLower(base)
	switch path.Ext(name) {
	case ".txt", ".md", ".json", ".license", ".rst":
		return true
	}
	stem := strings.TrimSuffix(name, path.Ext(name))
	switch stem {
	case "license", "licence", "copying", "readme", "notice", "authors", "changelog":
		return true
	}
	return false
}

// extractPerm decides the mode for an extracted file: documents and
// licences 0644, known executables / .exe / members carrying an exec
// bit 0755, everything else 0644. Setuid/setgid/sticky bits from the
// archive are never honoured.
func extractPerm(destRel string, memberMode os.FileMode) os.FileMode {
	base := path.Base(destRel)
	if isDocFile(base) {
		return 0o644
	}
	if isKnownExecutable(base) || strings.HasSuffix(strings.ToLower(base), ".exe") ||
		memberMode&0o111 != 0 {
		return 0o755
	}
	return 0o644
}

// pickSmokeExecutable finds the file to smoke-run: the component's own
// binary first (ffmpeg -> ffmpeg[.exe], aria2c -> aria2c[.exe]), then
// any known executable, then any .exe. Documents are never candidates.
// No candidate is an explicit error naming what was extracted.
func pickSmokeExecutable(compID string, files []string) (string, error) {
	match := func(want string) string {
		for _, f := range files {
			base := strings.ToLower(path.Base(f))
			if base == want || base == want+".exe" {
				return f
			}
		}
		return ""
	}
	if f := match(strings.ToLower(compID)); f != "" {
		return f, nil
	}
	for _, k := range knownExecutables {
		if f := match(k); f != "" {
			return f, nil
		}
	}
	for _, f := range files {
		if strings.HasSuffix(strings.ToLower(f), ".exe") && !isDocFile(path.Base(f)) {
			return f, nil
		}
	}
	return "", fmt.Errorf("提取文件里找不到可冒烟的可执行文件（组件 %s，文件 %v）", compID, files)
}

// stageDest joins destRel under stage, rejecting anything escaping it.
func stageDest(stage, destRel string) (string, error) {
	if !validExtractPath(destRel) {
		return "", fmt.Errorf("提取路径非法: %q", destRel)
	}
	dest := filepath.Join(stage, filepath.FromSlash(destRel))
	if !strings.HasPrefix(dest, filepath.Clean(stage)+string(os.PathSeparator)) {
		return "", fmt.Errorf("提取路径越界: %q", destRel)
	}
	return dest, nil
}

// extractZipAllowlist extracts only the members named in extract
// (member -> relative dest). Path traversal, absolute paths, symlinks,
// special files, duplicate members/dests and oversize content are
// rejected; unlisted members are never written. Sizes are counted from
// the actual streamed bytes — the ZIP header's UncompressedSize is
// attacker-controlled and never trusted for the limits.
func extractZipAllowlist(archivePath, stage string, extract map[string]string) ([]string, error) {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, fmt.Errorf("归档不是有效 zip: %w", err)
	}
	defer r.Close()
	if len(r.File) > maxZipEntries {
		return nil, fmt.Errorf("归档条目过多（%d > %d）", len(r.File), maxZipEntries)
	}
	var total int64
	found := map[string]bool{}
	seenDest := map[string]bool{}
	var files []string
	for _, f := range r.File {
		destRel, ok := extract[f.Name]
		if !ok {
			continue
		}
		if found[f.Name] {
			return nil, fmt.Errorf("归档含重复条目，拒绝: %s", f.Name)
		}
		if seenDest[destRel] {
			return nil, fmt.Errorf("提取目标重复，拒绝: %s", destRel)
		}
		mode := f.FileInfo().Mode()
		if mode&os.ModeSymlink != 0 || mode&os.ModeType != 0 {
			return nil, fmt.Errorf("归档含符号链接/特殊文件，拒绝: %s", f.Name)
		}
		dest, err := stageDest(stage, destRel)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		perm := extractPerm(destRel, mode)
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
		if err != nil {
			rc.Close()
			return nil, err
		}
		// Stream at most the tighter of the per-file and remaining
		// total budget (+1 to detect overflow) and count actual bytes.
		budget := maxExtractFileBytes
		if rem := maxExtractBytes - total; rem < budget {
			budget = rem
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, budget+1))
		rc.Close()
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil || n > budget {
			os.Remove(dest) // never leave a partial/oversize file behind
			switch {
			case n > budget:
				return nil, fmt.Errorf("归档成员解压超过上限（单文件 %d / 总量 %d 字节）: %s",
					maxExtractFileBytes, maxExtractBytes, f.Name)
			case copyErr != nil:
				return nil, copyErr
			default:
				return nil, closeErr
			}
		}
		if err := os.Chmod(dest, perm); err != nil {
			os.Remove(dest)
			return nil, err
		}
		total += n
		found[f.Name] = true
		seenDest[destRel] = true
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
		dest, err := stageDest(stage, destRel)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		src, err := os.Open(archivePath)
		if err != nil {
			return nil, err
		}
		perm := extractPerm(destRel, 0)
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
		if err != nil {
			src.Close()
			return nil, err
		}
		// Stream with the same actual-byte cap as zip extraction
		// instead of reading the whole archive into memory.
		n, copyErr := io.Copy(out, io.LimitReader(src, maxExtractFileBytes+1))
		src.Close()
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil || n > maxExtractFileBytes {
			os.Remove(dest)
			if n > maxExtractFileBytes {
				return nil, fmt.Errorf("raw 资产超过单文件上限 %d 字节", maxExtractFileBytes)
			}
			if copyErr != nil {
				return nil, copyErr
			}
			return nil, closeErr
		}
		if err := os.Chmod(dest, perm); err != nil {
			os.Remove(dest)
			return nil, err
		}
		return []string{destRel}, nil
	}
	return nil, fmt.Errorf("raw 资产映射为空")
}

// cappedBuffer keeps at most limit bytes of smoke output so a spewing
// binary cannot exhaust memory; excess is counted and discarded.
type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if rem := c.limit - c.buf.Len(); rem > 0 {
		if len(p) > rem {
			c.buf.Write(p[:rem])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func runSmoke(ctx context.Context, exe string, args []string) (string, error) {
	smokeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(smokeCtx, exe, args...)
	// Don't hang past the timeout on grandchildren holding the pipes.
	cmd.WaitDelay = 2 * time.Second
	out := &cappedBuffer{limit: 64 << 10}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	text := strings.TrimSpace(out.buf.String())
	if len(text) > 2000 {
		text = text[:2000]
	}
	if err != nil {
		return text, fmt.Errorf("%s %v: %w (%s)", filepath.Base(exe), args, err, text)
	}
	return text, nil
}
