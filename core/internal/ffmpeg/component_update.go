package ffmpeg

// In-app FFmpeg component update, built on update.InstallComponent:
// manifest (trust anchor) -> mirror download with size cap -> sha256
// verify -> allowlist extract -> smoke (-version) -> atomic dir swap ->
// rollback keeps the previous build. Nothing runs before hash verification.
//
// Layout: <installRoot>/ffmpeg/ffmpeg[.exe] + ffprobe[.exe] + LICENSE,
// matching the bundled layout next to the core executable, so Tool.bin()
// finds the updated build the same way as the shipped one.

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"wcd/internal/update"
)

// BundledVersion is the FFmpeg version pinned in
// packaging/components.lock.json for the shipped bundle. Bump together
// with the lockfile (and re-pin hashes) when the bundle is refreshed.
const BundledVersion = "9.1"

// UpdateComponent installs the ffmpeg component from a validated manifest
// into installRoot. currentVersion is compared first: no downgrade, no
// reinstall of the same version unless force is set.
func UpdateComponent(ctx context.Context, manifest *update.Manifest, installRoot, currentVersion string, force bool) (*update.InstallResult, error) {
	comp := manifest.Find("ffmpeg")
	if comp == nil {
		return nil, fmt.Errorf("组件清单中没有 ffmpeg")
	}
	asset := comp.AssetFor(runtime.GOOS, runtime.GOARCH)
	if asset == nil {
		return nil, fmt.Errorf("组件清单没有 %s/%s 的 FFmpeg 资产", runtime.GOOS, runtime.GOARCH)
	}
	if !force && currentVersion != "" && update.Compare(comp.Version, currentVersion) <= 0 {
		return nil, fmt.Errorf("FFmpeg 已是最新（当前 %s，清单 %s）", currentVersion, comp.Version)
	}
	// Smoke must show the manifest version, e.g. "ffmpeg version 9.1-...".
	if asset.SmokeContains == "" {
		asset.SmokeContains = "ffmpeg version " + comp.Version
	}
	if len(asset.SmokeArgs) == 0 {
		asset.SmokeArgs = []string{"-version"}
	}
	return update.InstallComponent(ctx, comp, asset, installRoot)
}

// InstalledTool returns a Tool pointing at the component-installed FFmpeg
// under installRoot, for callers that manage components outside the
// bundled directory (e.g. per-user data dir when the install dir is
// read-only).
func InstalledTool(installRoot string) *Tool {
	name := "ffmpeg"
	if runtime.GOOS == "windows" {
		name = "ffmpeg.exe"
	}
	return &Tool{Path: filepath.Join(installRoot, "ffmpeg", name)}
}

// ParseVersion extracts "9.1" from `ffmpeg -version` first-line output
// like "ffmpeg version 9.1-essentials_build-www.gyan.dev ...".
func ParseVersion(versionLine string) string {
	fields := strings.Fields(versionLine)
	for i, f := range fields {
		if f == "version" && i+1 < len(fields) {
			v := fields[i+1]
			if j := strings.IndexAny(v, "-+"); j >= 0 {
				v = v[:j]
			}
			return v
		}
	}
	return ""
}
