package api

// App self-update download/install + engineConfig compatibility switch,
// wired for the Qt menu bar / update dialog (user device feedback
// 2027-01-01: update check could only detect, never download/install;
// render-path light could never go green without a compat switch).
//
// Download: GitHub Releases is authoritative (version + SHA256SUMS.txt);
// Enzonic/pluwen mirrors only carry bytes and are configured via env
// (WCD_ENZONIC_BASE / WCD_PLUWEN_BASE), never guessed in code. The
// installer bytes are verified against the GitHub SHA256SUMS before the
// path is handed to the UI; install restores the network first, then
// launches the installer detached so this app can exit.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"wcd/internal/proxy"
	"wcd/internal/repair"
	"wcd/internal/update"
)

func (s *Server) updateRepo() string {
	if strings.TrimSpace(s.UpdateRepo) != "" {
		return strings.TrimSpace(s.UpdateRepo)
	}
	return "kaylechou/wechat-channels-downloader"
}

// dataDir derives the core data dir from CADir's parent (same derivation
// backupPath uses); empty CADir falls back to ~/.wcd.
func (s *Server) dataDir() string {
	if s.CADir != "" {
		return filepath.Dir(s.CADir)
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".wcd")
}

func mirrorConfig() update.MirrorConfig {
	return update.MirrorConfig{
		EnzonicBase: strings.TrimSpace(os.Getenv("WCD_ENZONIC_BASE")),
		PluwenBase:  strings.TrimSpace(os.Getenv("WCD_PLUWEN_BASE")),
	}
}

// handleUpdateDownload downloads the newest release's installer for this
// platform with the accelerated segmented downloader (multi-connection
// Range, resume, mirror fallback) and verifies it against the GitHub
// SHA256SUMS.txt. Synchronous: the UI shows an indeterminate progress
// dialog; a failed/interrupted download keeps its .part state so the
// next call resumes instead of restarting.
func (s *Server) handleUpdateDownload(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decodeBody(w, r, &body, true) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	rel, err := update.CheckGitHubChannel(ctx, s.updateRepo(), true)
	if err != nil {
		writeError(w, http.StatusBadGateway, "检查更新失败: "+err.Error())
		return
	}
	if !update.IsNewer(Version, rel.Tag) {
		writeError(w, http.StatusConflict,
			fmt.Sprintf("当前 %s 已是最新（%s），无需下载", Version, rel.Tag))
		return
	}
	name, url, ok := update.PickAppAsset(rel, runtime.GOOS, runtime.GOARCH)
	if !ok {
		writeError(w, http.StatusNotFound,
			fmt.Sprintf("最新版 %s 没有适用于 %s/%s 的安装包，请打开发布页手动下载: %s",
				rel.Tag, runtime.GOOS, runtime.GOARCH, rel.HTMLURL))
		return
	}
	sumsURL := rel.Assets["SHA256SUMS.txt"]
	if sumsURL == "" {
		writeError(w, http.StatusBadGateway, "发布缺少 SHA256SUMS.txt，拒绝下载未校验的安装包")
		return
	}
	sums, err := update.FetchSHA256Sums(ctx, sumsURL)
	if err != nil {
		writeError(w, http.StatusBadGateway, "拉取 SHA256SUMS.txt 失败: "+err.Error())
		return
	}
	want := sums[name]
	if !update.IsSHA256Hex(want) {
		writeError(w, http.StatusBadGateway, "SHA256SUMS.txt 中没有 "+name+" 的校验值，拒绝下载")
		return
	}
	destDir := filepath.Join(s.dataDir(), "updates")
	urls := mirrorConfig().AssetURLs(name, url)
	path, err := update.DownloadAppUpdate(ctx, urls, destDir, name, want, nil)
	if err != nil {
		writeError(w, http.StatusBadGateway,
			"下载更新失败（已下载部分保留，再次下载将断点续传）: "+err.Error())
		return
	}
	var size int64
	if fi, err := os.Stat(path); err == nil {
		size = fi.Size()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": rel.Tag, "current": Version,
		"asset_name": name, "path": path, "size": size, "sha256": want,
		"message": "更新包已下载并通过 SHA-256 校验。",
	})
}

// handleUpdateInstall restores the network (system proxy first) and then
// launches a previously downloaded installer. The path must live inside
// our updates dir — the UI never gets to launch arbitrary executables
// through this endpoint.
func (s *Server) handleUpdateInstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
	}
	if !decodeBody(w, r, &body, false) {
		return
	}
	updatesDir := filepath.Join(s.dataDir(), "updates")
	absDir, err := filepath.Abs(updatesDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	absPath, err := filepath.Abs(strings.TrimSpace(body.Path))
	if err != nil || absPath == absDir ||
		!strings.HasPrefix(absPath, absDir+string(filepath.Separator)) {
		writeError(w, http.StatusBadRequest, "安装包路径不在更新下载目录内，拒绝启动")
		return
	}
	if _, err := os.Stat(absPath); err != nil {
		writeError(w, http.StatusNotFound, "安装包不存在（可能已被清理），请重新下载更新")
		return
	}
	if err := s.restoreAndStop(); err != nil {
		s.writeStateError(w, "安装前还原网络失败，未启动安装程序: "+err.Error())
		return
	}
	if err := update.LaunchInstaller(absPath); err != nil {
		writeError(w, http.StatusInternalServerError, "启动安装程序失败: "+err.Error())
		return
	}
	st := s.stateSnapshot()
	st["ok"] = true
	st["version"] = Version
	st["path"] = absPath
	st["message"] = "安装程序已启动，系统代理已还原。请按安装向导完成升级（可关闭本程序）。"
	writeJSON(w, http.StatusOK, st)
}

// ---- engineConfig compatibility switch (render-path light) ----

type repairRecordFile struct {
	Record   *repair.Record `json:"record"`
	Restored bool           `json:"restored"`
}

func (s *Server) repairRecordPath() string {
	return filepath.Join(s.dataDir(), "repair-record.json")
}

// saveRepairRecord mirrors cmd/wcd's record format so cleanup
// --restore-all finds and restores the patch either way.
func (s *Server) saveRepairRecord(rec *repair.Record, restored bool) error {
	if err := os.MkdirAll(s.dataDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(repairRecordFile{Record: rec, Restored: restored}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.repairRecordPath(), b, 0o600); err != nil {
		return err
	}
	if !restored && rec != nil {
		proxy.MarkRuntimeEngineConfig(s.backupPath(), rec.ConfigPath, rec.BackupPath)
	}
	return nil
}

func (s *Server) loadRepairRecord() *repairRecordFile {
	b, err := os.ReadFile(s.repairRecordPath())
	if err != nil {
		return nil
	}
	var f repairRecordFile
	if json.Unmarshal(b, &f) != nil || f.Record == nil {
		return nil
	}
	return &f
}

// handleRepairCompat switches WeChat to the web rendering path
// (featureSwitch.handleFinder=false) with repair.Patch's backup +
// verify + rollback contract. Takes effect after WeChat fully restarts.
func (s *Server) handleRepairCompat(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decodeBody(w, r, &body, true) {
		return
	}
	path := repair.FindEngineConfig()
	if path == "" {
		writeError(w, http.StatusNotFound,
			"未找到 engineConfig.json：请先登录微信并打开一次视频号，再重试切换兼容模式")
		return
	}
	if v, err := repair.CurrentValue(path); err == nil && v != nil && !*v {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "version": Version, "config_path": path,
			"message": "已是兼容模式（网页路径），无需切换；若渲染路径灯仍不绿，请完全退出并重启微信后重新检测。",
		})
		return
	}
	rec, err := repair.Patch(path)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "切换兼容模式失败（未修改或已回滚）: "+err.Error())
		return
	}
	warn := ""
	if err := s.saveRepairRecord(rec, false); err != nil {
		warn = "（警告：还原记录保存失败，还原时需手动指定备份 " + rec.BackupPath + "）"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": Version, "config_path": rec.ConfigPath,
		"backup_path": rec.BackupPath,
		"message": "已切换兼容模式（handleFinder=false，原配置已备份）。" +
			"请完全退出并重启微信，再点一键检测，渲染路径应显示网页路径。" + warn,
	})
}

// handleRepairRestore restores engineConfig.json from the recorded
// backup, byte-for-byte, after repair.Restore's verification.
func (s *Server) handleRepairRestore(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decodeBody(w, r, &body, true) {
		return
	}
	f := s.loadRepairRecord()
	if f == nil || f.Restored {
		writeError(w, http.StatusNotFound, "没有可还原的兼容模式记录（未切换过或已还原）")
		return
	}
	if err := repair.Restore(f.Record); err != nil {
		writeError(w, http.StatusInternalServerError, "还原 engineConfig 失败: "+err.Error())
		return
	}
	_ = s.saveRepairRecord(f.Record, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": Version, "config_path": f.Record.ConfigPath,
		"backup_path": f.Record.BackupPath,
		"message":     "engineConfig 已还原到切换前。完全退出并重启微信后生效。",
	})
}
