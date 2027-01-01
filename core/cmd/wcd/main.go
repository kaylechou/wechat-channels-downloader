// wcd is the WeChat Channels downloader core: CLI + loopback API server
// for the Qt UI. Personal backup only: it captures media the user's own
// WeChat client can already play.
//
// Token handling: the Qt UI generates a per-run token and passes it on the
// core's stdin (-token-stdin), so it never appears in argv, the environment,
// or logs. Manual runs may set WCD_TOKEN; with neither, a random token is
// generated and written to <dataDir>/api-token (0600) — only the path is
// printed, never the token itself.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"errors"

	"wcd/internal/api"
	"wcd/internal/capture"
	"wcd/internal/cert"
	"wcd/internal/detect"
	"wcd/internal/download"
	"wcd/internal/ffmpeg"
	"wcd/internal/proxy"
	"wcd/internal/repair"
	"wcd/internal/rules"
)

func runtimeGOOS() string { return runtime.GOOS }

func dataDir() string {
	if d := os.Getenv("WCD_DATA_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".wcd")
}

// ffmpegManifestURL is the FFmpeg update-check source: the
// WCD_FFMPEG_MANIFEST environment override when set, else this project's
// GitHub Release components manifest.
func ffmpegManifestURL() string {
	if u := os.Getenv("WCD_FFMPEG_MANIFEST"); u != "" {
		return u
	}
	return ffmpeg.DefaultManifestURL
}

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		cmdServe(os.Args[2:])
	case "detect":
		ff := ffmpegTool()
		rep := detect.Run(filepath.Join(dataDir(), "ca"), ff)
		json.NewEncoder(os.Stdout).Encode(rep)
	case "decrypt":
		cmdDecrypt(os.Args[2:])
	case "download":
		cmdDownload(os.Args[2:])
	case "repair":
		cmdRepair(os.Args[2:])
	case "ca":
		cmdCA(os.Args[2:])
	case "cleanup":
		cmdCleanup(os.Args[2:])
	case "version":
		fmt.Printf("%s build=%s\n", api.Version, api.BuildID)
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `wcd — 微信视频号下载助手核心（个人备份）
用法:
  wcd serve [-port 0] [-proxy-port 0] [-out DIR] [-token-stdin]  启动核心 API（捕获经 API 开始）
  wcd detect                                                     环境检测（JSON）
  wcd decrypt -key N -in enc.mp4 -out out.mp4                    解密已下载的加密文件
  wcd download -url URL [-key N] [-audio] [-out DIR] [-timeout 2h]  直接下载并解密
  wcd repair patch|restore|show [-config PATH]                   engineConfig 兼容模式
  wcd repair --restore-all [--data-dir DIR]                      独立恢复：系统代理事务+证书信任+engineConfig（幂等，崩溃残留用）
  wcd ca ensure|remove|uninstall [--files-only]                  本地根证书生成/删除（默认同时撤系统信任）
  wcd cleanup --uninstall                                        卸载钩子：还原系统代理+删信任+还原 engineConfig（幂等）
  wcd version`)
}

func ffmpegTool() *ffmpeg.Tool {
	ff := &ffmpeg.Tool{}
	if p := os.Getenv("WCD_FFMPEG_PATH"); p != "" {
		ff.Path = p
	}
	return ff
}

const minTokenLen = 16

func validateToken(token, source string) (string, error) {
	token = strings.TrimSpace(token)
	if len(token) < minTokenLen {
		return "", fmt.Errorf("%s token 太短（至少 %d 字符）", source, minTokenLen)
	}
	return token, nil
}

// writeTokenFile writes the generated token with O_EXCL so it never
// follows a pre-planted symlink or truncates another instance's file.
// A stale regular file from a previous run is removed and retried once;
// a symlink is refused outright.
func writeTokenFile(path, token string) error {
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			if _, err := f.WriteString(token + "\n"); err != nil {
				f.Close()
				os.Remove(path)
				return err
			}
			if err := f.Close(); err != nil {
				os.Remove(path)
				return err
			}
			return nil
		}
		if !os.IsExist(err) {
			return err
		}
		fi, lerr := os.Lstat(path)
		if lerr != nil {
			return lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("api-token 路径不是普通文件，拒绝写入: %s", path)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return fmt.Errorf("api-token 文件被占用，无法独占创建: %s", path)
}

// removeTokenFileIfOurs deletes the token file only if it still holds
// exactly this run's token (another instance may have replaced it).
func removeTokenFileIfOurs(path, token string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if bytes.Equal(bytes.TrimSpace(b), []byte(token)) {
		os.Remove(path)
	}
}

// readToken resolves the API token without ever printing it. With
// tokenStdin, the first stdin line is the token and the rest of stdin is
// watched for EOF (parent UI gone => restore network and exit).
// The returned cleanup removes a generated api-token file at exit; it is
// a no-op for stdin/env tokens (the Qt UI reads its token from itself,
// and env tokens are the operator's). Cleanup runs after HTTP shutdown,
// so a manual client can read the file for the whole run.
func readToken(tokenStdin bool) (string, func(), error) {
	noop := func() {}
	if tokenStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		// NOTE: the buffered reader may hold bytes past the newline; the Qt
		// UI writes only the token line, then keeps the pipe open, so no
		// payload is lost. EOF watching uses the raw fd below.
		token := strings.TrimSpace(line)
		if token == "" && err != nil {
			return "", noop, fmt.Errorf("从 stdin 读取 token 失败: %w", err)
		}
		token, err = validateToken(token, "stdin")
		if err != nil {
			return "", noop, err
		}
		return token, noop, nil
	}
	if token := os.Getenv("WCD_TOKEN"); token != "" {
		token, err := validateToken(token, "WCD_TOKEN")
		if err != nil {
			return "", noop, err
		}
		return token, noop, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", noop, err
	}
	token := hex.EncodeToString(b)
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", noop, err
	}
	path := filepath.Join(dir, "api-token")
	if err := writeTokenFile(path, token); err != nil {
		return "", noop, err
	}
	log.Printf("未提供 token：已生成随机 token 并写入 %s（0600），API 请求需带 X-Token 头", path)
	return token, func() { removeTokenFileIfOurs(path, token) }, nil
}

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.Int("port", 0, "API port (0=random, reported on the WCD_READY line)")
	proxyPort := fs.Int("proxy-port", 0, "proxy port (0=random; used when capture starts)")
	out := fs.String("out", "", "default download dir")
	rulesPath := fs.String("rules", "", "signed rules json path")
	tokenStdin := fs.Bool("token-stdin", false, "read API token from first stdin line (Qt UI)")
	fs.Parse(args)
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "serve 不接受位置参数: %v\n", fs.Args())
		os.Exit(2)
	}
	if *port < 0 || *port > 65535 || *proxyPort < 0 || *proxyPort > 65535 {
		log.Fatal("端口超出范围（0-65535）")
	}
	if *out == "" {
		home, _ := os.UserHomeDir()
		*out = filepath.Join(home, "Videos", "视频号")
	}
	saveDir, err := api.ExpandSaveDir(*out)
	if err != nil {
		log.Fatalf("默认保存目录不合法: %v", err)
	}
	rls := rules.Default()
	if *rulesPath != "" {
		// Fail closed: unsigned/unpinned rules are rejected, built-ins used.
		if r, err := rules.LoadPinned(*rulesPath); err == nil {
			rls = r
		} else {
			log.Printf("规则加载失败（%v），用内置规则", err)
		}
	}
	token, cleanupToken, err := readToken(*tokenStdin)
	if err != nil {
		log.Fatal(err)
	}
	defer cleanupToken() // after HTTP shutdown below; see readToken
	caDir := filepath.Join(dataDir(), "ca")
	store := capture.NewStore()
	// CA is ensured lazily at capture start; the proxy is not started until
	// then either, so merely launching the core changes nothing on the OS.
	px := &proxy.Server{Rules: rls, Store: store, Log: log.Default()}
	ff := ffmpegTool()
	srv := &api.Server{
		Token: token, Store: store, Proxy: px, Rules: rls,
		Downloads:         download.NewManager(saveDir, ff),
		CADir:             caDir,
		DiagDir:           filepath.Join(dataDir(), "diag"),
		FFmpeg:            ff,
		SysProxyBackup:    filepath.Join(dataDir(), "sysproxy-backup.json"),
		DefaultSaveDir:    saveDir,
		ProxyPort:         *proxyPort,
		UpdateRepo:        os.Getenv("WCD_UPDATE_REPO"),
		FFmpegManifestURL: ffmpegManifestURL(),
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatalf("API 端口监听失败: %v", err)
	}
	// Heal a previous crashed session before serving: a non-CLEAN
	// runtime-state transaction (or legacy backup) means the system
	// proxy may still point at a dead proxy. Restore is transactional
	// and verified; failure keeps the snapshot and tells the user the
	// independent recovery entry instead of guessing.
	if tx, residue, rerr := proxy.Residue(srv.SysProxyBackup); residue {
		phase := "未知"
		if tx != nil {
			phase = string(tx.Phase)
		}
		log.Printf("检测到上次代理事务残留（阶段 %s），尝试自动还原…", phase)
		if rerr != nil {
			log.Printf("事务状态损坏: %v", rerr)
		}
		if err := srv.RestoreAndStop(); err != nil {
			log.Printf("警告：还原上次残留的系统代理失败: %v（快照保留，请运行 wcd repair --restore-all 或手动检查系统代理设置）", err)
		} else {
			log.Printf("已还原并验证上次异常退出残留的系统代理设置")
		}
	}
	httpSrv := srv.HTTPServer(ln.Addr().String())
	shutdown := make(chan string, 1)
	srv.OnShutdown = func() { shutdown <- "api" }
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		shutdown <- "signal " + sig.String()
	}()
	if *tokenStdin {
		go func() {
			// Parent UI closed/crashed: pipe EOF. Restore the network; if
			// restore fails keep running so the machine stays online via
			// the still-live proxy instead of pointing at a dead one.
			io.Copy(io.Discard, os.Stdin)
			if err := srv.RestoreAndStop(); err != nil {
				log.Printf("界面已退出但还原系统代理失败，核心保持运行以免断网: %v", err)
				return
			}
			shutdown <- "stdin-eof"
		}()
	}
	go func() {
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("API 服务失败: %v", err)
		}
	}()
	// Ready line for the UI: actual port, no token, placeholders match args.
	fmt.Printf("WCD_READY api=http://127.0.0.1:%d version=%s build=%s out=%s\n",
		ln.Addr().(*net.TCPAddr).Port, api.Version, api.BuildID, saveDir)
	log.Printf("核心已启动（版本 %s），等待界面开始捕获", api.Version)

	reason := <-shutdown
	log.Printf("核心退出（%s）：还原系统代理并停止捕获…", reason)
	if err := srv.RestoreAndStop(); err != nil {
		log.Printf("警告：退出时还原失败: %v（请手动检查系统代理设置）", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(ctx); err != nil {
		log.Printf("API 服务关闭超时: %v", err)
		httpSrv.Close()
	}
}

func cmdDecrypt(args []string) {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	key := fs.String("key", "", "decodeKey")
	in := fs.String("in", "", "input")
	out := fs.String("out", "", "output")
	fs.Parse(args)
	k, err := strconv.ParseUint(*key, 10, 64)
	if err != nil || *in == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "需要 -key -in -out")
		os.Exit(2)
	}
	if err := decryptFile(*in, *out, k); err != nil {
		log.Fatal(err)
	}
	fmt.Println("解密完成:", *out)
}

func cmdDownload(args []string) {
	fs := flag.NewFlagSet("download", flag.ExitOnError)
	url := fs.String("url", "", "media url")
	key := fs.String("key", "", "decodeKey")
	title := fs.String("title", "视频号视频", "title")
	audio := fs.Bool("audio", false, "audio only")
	out := fs.String("out", ".", "output dir")
	timeout := fs.Duration("timeout", 2*time.Hour, "overall timeout (0 = no timeout)")
	fs.Parse(args)
	if *url == "" {
		fmt.Fprintln(os.Stderr, "需要 -url")
		os.Exit(2)
	}
	item := capture.Item{Title: *title, MediaURL: *url}
	if *key != "" {
		k, err := strconv.ParseUint(*key, 10, 64)
		if err != nil {
			log.Fatal(err)
		}
		item.DecodeKey, item.HasKey = k, true
	}
	mode := download.ModeVideo
	if *audio {
		mode = download.ModeAudio
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if *timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}
	mgr := download.NewManager(*out, ffmpegTool())
	t := mgr.Enqueue(ctx, item, mode)
	deadline := time.Time{}
	if *timeout > 0 {
		deadline = time.Now().Add(*timeout + 30*time.Second)
	}
	for {
		for _, cur := range mgr.Tasks() {
			if cur.ID == t.ID && (cur.Status == "done" || cur.Status == "failed") {
				json.NewEncoder(os.Stdout).Encode(cur)
				if cur.Status == "failed" {
					os.Exit(1)
				}
				return
			}
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			fmt.Fprintf(os.Stderr, "下载超时（%s），任务未完成\n", *timeout)
			os.Exit(1)
		}
		sleepMS(300)
	}
}

// parseRestoreAllArgs parses `repair --restore-all [--data-dir DIR]...`.
func parseRestoreAllArgs(args []string) ([]string, error) {
	if len(args) < 1 || (args[0] != "--restore-all" && args[0] != "-restore-all" && args[0] != "restore-all") {
		return nil, fmt.Errorf("repair --restore-all [--data-dir DIR]")
	}
	var dirs []string
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--data-dir", "-data-dir":
			if i+1 >= len(args) {
				return nil, fmt.Errorf("--data-dir 需要目录参数")
			}
			i++
			dirs = append(dirs, args[i])
		default:
			return nil, fmt.Errorf("未知 repair --restore-all 参数: %s", args[i])
		}
	}
	return dirs, nil
}

func cmdRepair(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "repair patch|restore|show|--restore-all")
		os.Exit(2)
	}
	if args[0] == "--restore-all" || args[0] == "-restore-all" || args[0] == "restore-all" {
		dirs, err := parseRestoreAllArgs(args)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if len(dirs) == 0 {
			dirs = candidateDataDirs()
		}
		// Independent recovery entry: works without the Qt UI or a
		// running core, e.g. after a crash left the system proxy
		// pointing at a dead capture proxy.
		if failures := runRestoreAll(dirs); len(failures) > 0 {
			fmt.Fprintf(os.Stderr, "repair --restore-all 未完全成功（%d 项失败），快照保留，请按上方提示手动检查后重试\n", len(failures))
			os.Exit(1)
		}
		fmt.Println("repair --restore-all 完成：系统代理、证书信任、engineConfig 均已还原验证或无需还原")
		return
	}
	switch args[0] {
	case "show", "patch", "restore":
	default:
		fmt.Fprintf(os.Stderr, "未知 repair 子命令: %s（应为 patch|restore|show）\n", args[0])
		os.Exit(2)
	}
	fs := flag.NewFlagSet("repair", flag.ExitOnError)
	config := fs.String("config", "", "engineConfig.json path")
	backup := fs.String("backup", "", "backup path (restore)")
	fs.Parse(args[1:])
	path := *config
	if path == "" {
		path = repair.FindEngineConfig()
	}
	if path == "" {
		log.Fatal("未找到 engineConfig.json，请用 -config 指定")
	}
	switch args[0] {
	case "show":
		v, err := repair.CurrentValue(path)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s handleFinder=%v\n", path, v)
	case "patch":
		rec, err := repair.Patch(path)
		if err != nil {
			log.Fatal(err)
		}
		if err := saveRepairRecord(rec, false); err != nil {
			log.Printf("警告：保存还原记录失败（cleanup 将靠备份文件查找）: %v", err)
		}
		json.NewEncoder(os.Stdout).Encode(rec)
		fmt.Println("已切换兼容模式，完全退出并重启微信后生效；还原: wcd repair restore -config", path, "-backup", rec.BackupPath)
	case "restore":
		if *backup == "" {
			fmt.Fprintln(os.Stderr, "需要 -backup")
			os.Exit(2)
		}
		rec := &repair.Record{ConfigPath: path, BackupPath: *backup}
		if err := repair.Restore(rec); err != nil {
			log.Fatal(err)
		}
		saveRepairRecord(rec, true)
		fmt.Println("已还原:", path)
	}
}

// parseCAArgs parses `ca ensure|remove|uninstall [--system|--files-only]
// [--ca-dir DIR]`. remove/uninstall revoke system trust by default;
// --files-only is the explicit opt-out (trust entry then remains and the
// output says so). uninstall always revokes (no --files-only).
func parseCAArgs(args []string) (action, caDir string, system bool, err error) {
	if len(args) < 1 {
		return "", "", false, fmt.Errorf("ca ensure|remove|uninstall [--files-only] [--ca-dir DIR]")
	}
	action = args[0]
	switch action {
	case "ensure", "remove", "uninstall":
	default:
		return "", "", false, fmt.Errorf("未知 ca 子命令: %s（应为 ensure|remove|uninstall）", action)
	}
	system = action != "ensure"
	filesOnly := false
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--system", "-system":
			system = true
		case "--files-only", "-files-only":
			if action == "uninstall" {
				return "", "", false, fmt.Errorf("ca uninstall 必须撤系统信任，不能 --files-only（只删文件用 ca remove --files-only）")
			}
			system = false
			filesOnly = true
		case "--ca-dir", "-ca-dir":
			if i+1 >= len(args) {
				return "", "", false, fmt.Errorf("--ca-dir 需要目录参数")
			}
			i++
			caDir = args[i]
		default:
			return "", "", false, fmt.Errorf("未知 ca 参数: %s", args[i])
		}
	}
	if action == "ensure" && filesOnly {
		return "", "", false, fmt.Errorf("ca ensure 不接受 --files-only")
	}
	return action, caDir, system, nil
}

// removeCATrustAndFiles revokes trust by the on-disk ca.crt fingerprint
// (when system) and only then deletes the files, so a revocation failure
// keeps ca.crt for a retry instead of losing the fingerprint. With no
// ca.crt, success requires the store to provably have no leftover entry.
// ErrTrustUnsupported (no automatic trust on this OS) is a note, not a
// failure. Never EnsureCA: removing must not generate a fresh CA.
func removeCATrustAndFiles(caDir string, system bool) error {
	if system {
		caPath := filepath.Join(caDir, "ca.crt")
		if _, err := os.Stat(caPath); err == nil {
			if err := cert.RemoveTrustByCertFile(caPath); err != nil &&
				!errors.Is(err, cert.ErrTrustUnsupported) {
				return fmt.Errorf("移除系统信任失败（本地 CA 文件保留，可重试）: %w", err)
			}
		} else {
			present, known, detail := detect.TrustPresentIn(caDir)
			switch {
			case known && !present:
				// Nothing installed: idempotent success.
			case known && present:
				return fmt.Errorf("本地 ca.crt 已不存在，无法按指纹删除残留信任：%s", detail)
			default:
				if runtimeGOOS() == "windows" || runtimeGOOS() == "darwin" {
					return fmt.Errorf("无法确认证书信任状态：%s", detail)
				}
				// Unsupported OS: nothing was auto-installed.
			}
		}
	}
	var errs []string
	for _, name := range []string{"ca.crt", "ca.key"} {
		if err := os.Remove(filepath.Join(caDir, name)); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("删除本地 CA 文件失败: %s", strings.Join(errs, "；"))
	}
	return nil
}

func cmdCA(args []string) {
	action, caDir, system, err := parseCAArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if caDir == "" {
		caDir = filepath.Join(dataDir(), "ca")
	}
	switch action {
	case "ensure":
		ca, err := cert.EnsureCA(caDir)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("CA 证书:", ca.CertPath())
		if !ca.NameConstrained() {
			fmt.Println("提示：现有 CA 为旧版根证书（无域名约束，可继续使用）；如需轮换，先 wcd ca uninstall 再 wcd ca ensure，应用不会自动删除你的信任")
		}
		fmt.Println("开始捕获时核心会自动安装信任；卸载用 wcd ca uninstall")
	case "remove", "uninstall":
		if err := removeCATrustAndFiles(caDir, system); err != nil {
			log.Fatalf("CA %s 未完全成功: %v", action, err)
		}
		if system {
			fmt.Println("系统信任与本地 CA 文件已删除")
		} else {
			fmt.Println("本地 CA 文件已删除（按 --files-only 未动系统信任；撤信任用 wcd ca uninstall）")
		}
	}
}

// ---- cleanup --uninstall: NSIS uninstall hook contract ----
// Idempotent: exit 0 when everything is restored or nothing needed
// restoring; non-zero when any step that was needed failed. Never touches
// a system proxy we did not set (no backup file = nothing to restore).

type repairRecordFile struct {
	Record   *repair.Record `json:"record"`
	Restored bool           `json:"restored"`
}

func repairRecordPath() string { return filepath.Join(dataDir(), "repair-record.json") }

func saveRepairRecord(rec *repair.Record, restored bool) error {
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(repairRecordFile{Record: rec, Restored: restored}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(repairRecordPath(), b, 0o600); err != nil {
		return err
	}
	if !restored && rec != nil {
		proxy.MarkRuntimeEngineConfig(
			filepath.Join(dataDir(), "sysproxy-backup.json"), rec.ConfigPath, rec.BackupPath)
	}
	return nil
}

func loadRepairRecord() *repairRecordFile {
	b, err := os.ReadFile(repairRecordPath())
	if err != nil {
		return nil
	}
	var f repairRecordFile
	if json.Unmarshal(b, &f) != nil || f.Record == nil {
		return nil
	}
	return &f
}

// candidateDataDirs lists where a previous run may have left state: the
// core default (~/.wcd or WCD_DATA_DIR) plus the Qt AppData location older
// builds used, so cleanup finds the proxy backup either way.
func candidateDataDirs() []string {
	dirs := []string{dataDir()}
	home, _ := os.UserHomeDir()
	if appdata := os.Getenv("APPDATA"); appdata != "" {
		dirs = append(dirs, filepath.Join(appdata, "JKSPACE", "WeChatChannelsDownloader"))
	}
	if home != "" {
		dirs = append(dirs,
			filepath.Join(home, "Library", "Application Support", "JKSPACE", "WeChatChannelsDownloader"),
			filepath.Join(home, ".local", "share", "JKSPACE", "WeChatChannelsDownloader"),
		)
	}
	seen := map[string]bool{}
	out := dirs[:0]
	for _, d := range dirs {
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func cmdCleanup(args []string) {
	uninstall := false
	for _, a := range args {
		switch a {
		case "--uninstall", "-uninstall":
			uninstall = true
		default:
			fmt.Fprintf(os.Stderr, "未知 cleanup 参数: %s（仅支持 --uninstall）\n", a)
			os.Exit(2)
		}
	}
	if !uninstall {
		fmt.Fprintln(os.Stderr, "用法: wcd cleanup --uninstall")
		os.Exit(2)
	}
	if failures := runRestoreAll(candidateDataDirs()); len(failures) > 0 {
		fmt.Fprintf(os.Stderr, "cleanup 未完全成功（%d 项失败），请按上方提示手动检查后重试\n", len(failures))
		os.Exit(1)
	}
	fmt.Println("cleanup 完成：系统代理、证书信任、engineConfig 均已还原或无需还原")
}

// restoreProxyDirs transactionally restores the system proxy for every
// data dir holding a residue (non-CLEAN runtime state or legacy
// backup). Dirs without residue are never touched — a proxy we did not
// set is not ours to clear. Restore verifies the OS read-back before
// deleting snapshot/backup, so a reported success is proven, and a
// failure keeps the snapshot for the next attempt.
func restoreProxyDirs(dirs []string) (failures []string, acted bool) {
	for _, dir := range dirs {
		backup := filepath.Join(dir, "sysproxy-backup.json")
		tx, residue, rerr := proxy.Residue(backup)
		if !residue {
			continue
		}
		acted = true
		phase := "未知"
		if tx != nil {
			phase = string(tx.Phase)
		}
		if err := proxy.RestoreSystemProxy(backup); err != nil {
			failures = append(failures, fmt.Sprintf("还原系统代理（%s，阶段 %s）: %v", dir, phase, err))
			fmt.Printf("[失败] 还原系统代理（%s，阶段 %s）: %v\n", dir, phase, err)
		} else {
			note := ""
			if rerr != nil {
				note = "（事务状态损坏，已按备份恢复）"
			}
			fmt.Printf("[完成] 还原系统代理（%s，阶段 %s，已验证）%s\n", dir, phase, note)
		}
	}
	return failures, acted
}

// runRestoreAll is the shared recovery sequence behind
// `repair --restore-all` and the NSIS `cleanup --uninstall` hook:
// system-proxy transaction, CA trust, engineConfig. Idempotent: exit
// failures only for steps that were needed and failed.
func runRestoreAll(dirs []string) []string {
	var failures []string
	step := func(name string, err error, note string) {
		if err != nil {
			failures = append(failures, name+": "+err.Error())
			fmt.Printf("[失败] %s: %v\n", name, err)
		} else {
			fmt.Printf("[完成] %s%s\n", name, note)
		}
	}

	// 1. System proxy transaction(s).
	proxyFailures, acted := restoreProxyDirs(dirs)
	failures = append(failures, proxyFailures...)
	if !acted {
		step("还原系统代理", nil, "（无本应用事务残留，无需还原，不盲清用户代理）")
	}

	// 2. CA trust: remove by fingerprint from every candidate data dir
	// that still holds ca.crt (idempotent). Files are kept — deleting
	// user data is a separate explicit choice — so a failure here can
	// be retried with the fingerprint intact.
	step("删除证书信任", cleanupCATrustDirs(dirs), "")

	// 3. engineConfig compatibility mode.
	step("还原 engineConfig", cleanupEngineConfig(), "")
	return failures
}

// cleanupCATrust revokes trust for each distinct on-disk CA fingerprint
// found under the candidate data dirs. No ca.crt anywhere: success only
// if no leftover same-name entry exists (or this OS never auto-installed
// trust); a leftover is a visible failure, never deleted by name.
func cleanupCATrustDirs(dirs []string) error {
	seen := map[string]bool{}
	found := false
	var errs []string
	for _, dir := range dirs {
		caDir := filepath.Join(dir, "ca")
		caPath := filepath.Join(caDir, "ca.crt")
		tp, err := cert.FingerprintOfCertFile(caPath)
		if err != nil {
			continue // no (parseable) CA here
		}
		found = true
		if seen[tp] {
			continue
		}
		seen[tp] = true
		if present, known, _ := detect.TrustPresentIn(caDir); known && !present {
			continue // already removed: idempotent
		}
		if err := cert.RemoveTrustByFingerprint(tp); err != nil &&
			!errors.Is(err, cert.ErrTrustUnsupported) {
			errs = append(errs, fmt.Sprintf("%s（指纹 %s）: %v", caPath, tp, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("移除系统信任失败（CA 文件保留，可重试）: %s", strings.Join(errs, "；"))
	}
	if found {
		return nil
	}
	present, known, detail := detect.TrustPresentIn(filepath.Join(dataDir(), "ca"))
	switch {
	case known && !present:
		return nil
	case known && present:
		return fmt.Errorf("本地 ca.crt 已不存在，无法按指纹删除残留信任：%s", detail)
	default:
		if runtimeGOOS() == "windows" || runtimeGOOS() == "darwin" {
			return fmt.Errorf("无法确认证书信任状态：%s", detail)
		}
		return nil // Linux etc.: InstallTrust never auto-installed there.
	}
}

func cleanupEngineConfig() error {
	configPath := repair.FindEngineConfig()
	recFile := loadRepairRecord()
	if recFile != nil && recFile.Restored {
		return nil // already restored by us; do not clobber newer config
	}
	if configPath == "" {
		if recFile != nil && recFile.Record.ConfigPath != "" {
			configPath = recFile.Record.ConfigPath
		} else {
			return nil // no WeChat config found: nothing to restore
		}
	}
	current, err := repair.CurrentValue(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if current == nil || *current {
		return nil // not in compatibility mode: nothing we patched
	}
	// handleFinder=false: restore from our record, else earliest backup.
	if recFile != nil && recFile.Record.ConfigPath == configPath {
		if err := repair.Restore(recFile.Record); err != nil {
			return err
		}
		saveRepairRecord(recFile.Record, true)
		return nil
	}
	backups, _ := filepath.Glob(configPath + ".wcd-backup-*")
	if len(backups) == 0 {
		// No evidence we patched it (may be WeChat's own value): do not
		// blindly rewrite the user's config, and stay idempotent.
		fmt.Println("提示：handleFinder=false 但无本应用备份记录，视为非本应用修改，不改动")
		return nil
	}
	// Backup names embed a timestamp; the earliest is the pre-patch original.
	earliest := backups[0]
	for _, b := range backups[1:] {
		if b < earliest {
			earliest = b
		}
	}
	rec := &repair.Record{ConfigPath: configPath, BackupPath: earliest}
	if err := repair.Restore(rec); err != nil {
		return err
	}
	saveRepairRecord(rec, true)
	return nil
}
