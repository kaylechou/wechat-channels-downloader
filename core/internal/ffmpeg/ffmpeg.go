// Package ffmpeg wraps the bundled FFmpeg for audio extraction and probing,
// and supports in-app FFmpeg updates (check, download, sha256 verify,
// replace, rollback).
//
// Safety contract: every exec has a timeout; extraction writes a temp
// file and never overwrites an existing output or the input; update
// manifest/binary URLs must be https, are fetched with the SSRF-safe
// dialer, size-capped, and sha256-verified before the new binary is ever
// executed. NOTE: sha256 from the same manifest is integrity, not a trust
// anchor — callers must fetch the manifest from a trusted https origin
// (or pin the expected hash out of band) before ApplyUpdate.
package ffmpeg

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"wcd/internal/safehttp"
	"wcd/internal/update"
)

const maxBinaryBytes = 300 << 20

type Tool struct {
	Path string // ffmpeg binary path; empty = look up in PATH
	// Timeout caps extraction (0 = 30min). Version/probe have short caps.
	Timeout time.Duration
}

func (t *Tool) bin() string {
	if t != nil && t.Path != "" {
		return t.Path
	}
	name := "ffmpeg"
	if runtime.GOOS == "windows" {
		name = "ffmpeg.exe"
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), "ffmpeg", name)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
		cand = filepath.Join(filepath.Dir(exe), name)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return name
}

func (t *Tool) Available() bool {
	_, err := exec.LookPath(t.bin())
	return err == nil
}

func withCap(ctx context.Context, cap time.Duration) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= cap {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, cap)
}

func (t *Tool) Version(ctx context.Context) (string, error) {
	ctx, cancel := withCap(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.bin(), "-version")
	cmd.WaitDelay = 2 * time.Second // don't wait on grandchildren holding pipes
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	line := strings.SplitN(string(out), "\n", 2)[0]
	return strings.TrimSpace(line), nil
}

func sameFile(a, b string) bool {
	aa, e1 := filepath.Abs(a)
	bb, e2 := filepath.Abs(b)
	if e1 == nil && e2 == nil && aa == bb {
		return true
	}
	fa, e1 := os.Stat(a)
	fb, e2 := os.Stat(b)
	return e1 == nil && e2 == nil && os.SameFile(fa, fb)
}

// ExtractAudio extracts AAC audio to out, which must not already exist
// and must differ from in. Output is produced in a temp file in the same
// directory and linked into place only on success.
func (t *Tool) ExtractAudio(ctx context.Context, in, out string) error {
	if in == "" || out == "" {
		return fmt.Errorf("输入/输出路径为空")
	}
	if sameFile(in, out) {
		return fmt.Errorf("拒绝原地提取：输入与输出是同一文件")
	}
	if fi, err := os.Stat(in); err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("输入不是普通文件: %s", in)
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("输出已存在，拒绝覆盖: %s", out)
	}
	ext := filepath.Ext(out)
	if ext == "" {
		ext = ".m4a"
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(out), ".wcd-audio-*"+ext)
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	tmpFile.Close()
	os.Remove(tmp) // ffmpeg creates it; keep the unique name
	defer os.Remove(tmp)

	timeout := 30 * time.Minute
	if t != nil && t.Timeout > 0 {
		timeout = t.Timeout
	}
	ctx, cancel := withCap(ctx, timeout)
	defer cancel()
	args := []string{"-nostdin", "-n", "-i", in, "-vn", "-c:a", "aac", "-b:a", "192k", tmp}
	cmd := exec.CommandContext(ctx, t.bin(), args...)
	cmd.WaitDelay = 5 * time.Second
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ffmpeg 提取音频失败: %v: %s", err, tail(string(b), 400))
	}
	if fi, err := os.Stat(tmp); err != nil || fi.Size() == 0 {
		return fmt.Errorf("ffmpeg 未产生音频输出")
	}
	if err := os.Link(tmp, out); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("输出已存在，拒绝覆盖: %s", out)
		}
		if _, serr := os.Lstat(out); serr == nil {
			return fmt.Errorf("输出已存在，拒绝覆盖: %s", out)
		}
		return os.Rename(tmp, out)
	}
	return nil
}

func (t *Tool) ProbeDuration(ctx context.Context, in string) (float64, error) {
	bin := t.bin()
	dir, base := filepath.Split(bin)
	probeBase := strings.Replace(base, "ffmpeg", "ffprobe", 1)
	probe := filepath.Join(dir, probeBase)
	ctx, cancel := withCap(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, probe, "-v", "error", "-show_entries", "format=duration", "-of", "json", in)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	var v struct {
		Format struct {
			Duration string `json:"duration"`
		} `json:"format"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return 0, err
	}
	d, err := strconv.ParseFloat(strings.TrimSpace(v.Format.Duration), 64)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("ffprobe 时长不合法: %q", v.Format.Duration)
	}
	return d, nil
}

// UpdateInfo describes an available FFmpeg update from a manifest.
type UpdateInfo struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// validateHTTPS is the shared public-https URL policy (safehttp):
// https only, no credentials, no loopback/private/local host. The
// dialer re-checks the resolved IP, so DNS cannot swap in a private
// address after this check.
func validateHTTPS(raw string) error {
	return safehttp.ValidateHTTPSURL(raw)
}

func (info *UpdateInfo) validate() error {
	if info == nil || info.Version == "" || len(info.Version) > 64 {
		return fmt.Errorf("FFmpeg 更新清单版本不合法")
	}
	if err := validateHTTPS(info.URL); err != nil {
		return fmt.Errorf("FFmpeg 更新地址不合法: %w", err)
	}
	sha := strings.ToLower(strings.TrimSpace(info.SHA256))
	if len(sha) != 64 {
		return fmt.Errorf("FFmpeg 更新清单 sha256 不合法")
	}
	if _, err := hex.DecodeString(sha); err != nil {
		return fmt.Errorf("FFmpeg 更新清单 sha256 不合法")
	}
	info.SHA256 = sha
	return nil
}

// updateClient is the pooled FFmpeg-update shape of the shared
// safehttp factory (previously a fresh Transport per call, leaking
// idle connections and drifting from the other update paths).
func updateClient() *http.Client {
	return safehttp.SharedClient("ffmpeg-update-10m", safehttp.Options{
		Timeout: 10 * time.Minute, HTTPSOnlyRedirects: true,
		MaxIdleConns: 4, MaxConnsPerHost: 4,
	})
}

// DefaultManifestURL is the FFmpeg update-check source used when
// WCD_FFMPEG_MANIFEST is not set: the components manifest published with
// this project's own GitHub Releases. The environment variable still
// overrides it.
const DefaultManifestURL = "https://github.com/kaylechou/wechat-channels-downloader/releases/latest/download/components-manifest.json"

// updateManifestWire accepts both manifest shapes: the legacy flat
// {version,url,sha256} and the components catalogue
// {schema_version,generated_at,components:[{id:ffmpeg,version,assets[]}]}.
type updateManifestWire struct {
	UpdateInfo
	update.Manifest
}

// parseUpdateManifest extracts the FFmpeg UpdateInfo from either manifest
// shape. For a components manifest it selects the ffmpeg component's
// asset for platform/arch and takes version from the component and
// url/sha256 from that asset (first URL = authoritative source).
//
// This is a version check/display path only. A components manifest's
// asset is an archive, and installing from it must go through the signed
// manifest gate (update.ParseManifest + UpdateComponent); the returned
// info must never be fed to ApplyUpdate to bypass that gate. Signature
// verification therefore deliberately does not happen here — nothing is
// downloaded or executed on the strength of this parse.
func parseUpdateManifest(data []byte, platform, arch string) (*UpdateInfo, error) {
	var wire updateManifestWire
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return nil, fmt.Errorf("FFmpeg 更新清单解析失败: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("FFmpeg 更新清单解析失败: JSON 后有多余数据")
	}
	if len(wire.Components) > 0 {
		if wire.Version != "" || wire.URL != "" || wire.SHA256 != "" {
			return nil, fmt.Errorf("FFmpeg 更新清单格式混杂（同时有扁平字段与 components），拒绝")
		}
		comp := wire.Manifest.Find("ffmpeg")
		if comp == nil {
			return nil, fmt.Errorf("组件清单中没有 ffmpeg，无法检查 FFmpeg 更新")
		}
		asset := comp.AssetFor(platform, arch)
		if asset == nil {
			return nil, fmt.Errorf("组件清单 FFmpeg 版本 %s 没有 %s/%s 资产，无法确认本机 FFmpeg 更新", comp.Version, platform, arch)
		}
		if len(asset.URLs) == 0 {
			return nil, fmt.Errorf("组件清单 FFmpeg %s/%s 资产没有下载地址", platform, arch)
		}
		info := &UpdateInfo{Version: comp.Version, URL: asset.URLs[0], SHA256: asset.SHA256}
		if err := info.validate(); err != nil {
			return nil, err
		}
		return info, nil
	}
	info := wire.UpdateInfo
	if err := info.validate(); err != nil {
		return nil, err
	}
	return &info, nil
}

// CheckUpdate fetches an FFmpeg update manifest over https and returns
// the available version. Both the legacy flat {version,url,sha256}
// shape and this project's components-manifest.json shape are accepted
// (see parseUpdateManifest for the display-only trust boundary).
func CheckUpdate(ctx context.Context, manifestURL string) (*UpdateInfo, error) {
	if err := validateHTTPS(manifestURL); err != nil {
		return nil, err
	}
	ctx, cancel := withCap(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := updateClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("FFmpeg 更新清单 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 1<<20 {
		return nil, fmt.Errorf("FFmpeg 更新清单过大")
	}
	return parseUpdateManifest(body, runtime.GOOS, runtime.GOARCH)
}

// ApplyUpdate downloads the new binary, verifies sha256, smoke-tests it,
// then swaps it in keeping a unique .bak for rollback. On any failure the
// old binary stays in place.
func ApplyUpdate(ctx context.Context, info *UpdateInfo, dest string) error {
	if err := info.validate(); err != nil {
		return err
	}
	if dest == "" {
		return fmt.Errorf("FFmpeg 目标路径为空")
	}
	dir := filepath.Dir(dest)
	tmpFile, err := os.CreateTemp(dir, ".wcd-ffmpeg-new-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmp)
	if err := downloadVerify(ctx, info.URL, tmp, info.SHA256); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	testCtx, cancel := withCap(ctx, 15*time.Second)
	smoke := exec.CommandContext(testCtx, tmp, "-version")
	smoke.WaitDelay = 2 * time.Second
	err = smoke.Run()
	cancel()
	if err != nil {
		return fmt.Errorf("新 FFmpeg 无法运行，已保留旧版: %w", err)
	}
	// Keep the previous binary as a unique backup (never clobber an older
	// backup silently).
	var bak string
	if _, err := os.Stat(dest); err == nil {
		bak = fmt.Sprintf("%s.bak-%s", dest, time.Now().Format("20060102-150405.000000000"))
		if err := os.Rename(dest, bak); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, dest); err != nil {
		if bak != "" {
			if rbErr := os.Rename(bak, dest); rbErr != nil {
				return fmt.Errorf("替换失败且回滚失败（备份在 %s）: %v / %v", bak, err, rbErr)
			}
		}
		return err
	}
	return nil
}

func downloadVerify(ctx context.Context, rawURL, dest, wantSHA string) error {
	if err := validateHTTPS(rawURL); err != nil {
		return err
	}
	ctx, cancel := withCap(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := updateClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载 FFmpeg HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBinaryBytes {
		return fmt.Errorf("FFmpeg 包过大: %d", resp.ContentLength)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBinaryBytes+1))
	if err != nil {
		f.Close()
		return err
	}
	if n > maxBinaryBytes {
		f.Close()
		return fmt.Errorf("FFmpeg 包超过大小上限")
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		f.Close()
		return fmt.Errorf("FFmpeg 下载不完整: %d/%d", n, resp.ContentLength)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("FFmpeg sha256 不一致，拒绝替换")
	}
	return nil
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
