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
	"strconv"
	"strings"
	"syscall"
	"time"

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

func dataDir() string {
	if d := os.Getenv("WCD_DATA_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".wcd")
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
	fmt.Fprintln(os.Stderr, `wcd — 微信视频号下载器核心（个人备份）
用法:
  wcd serve [-port 0] [-proxy-port 0] [-out DIR] [-token-stdin]  启动核心 API（捕获经 API 开始）
  wcd detect                                                     环境检测（JSON）
  wcd decrypt -key N -in enc.mp4 -out out.mp4                    解密已下载的加密文件
  wcd download -url URL [-key N] [-audio] [-out DIR] [-timeout 2h]  直接下载并解密
  wcd repair patch|restore|show [-config PATH]                   engineConfig 兼容模式
  wcd ca ensure|remove|uninstall                                 本地根证书生成/删除/卸载信任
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

// readToken resolves the API token without ever printing it. With
// tokenStdin, the first stdin line is the token and the rest of stdin is
// watched for EOF (parent UI gone => restore network and exit).
func readToken(tokenStdin bool) (string, error) {
	if tokenStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		// NOTE: the buffered reader may hold bytes past the newline; the Qt
		// UI writes only the token line, then keeps the pipe open, so no
		// payload is lost. EOF watching uses the raw fd below.
		token := strings.TrimSpace(line)
		if token == "" {
			if err != nil {
				return "", fmt.Errorf("从 stdin 读取 token 失败: %w", err)
			}
			return "", fmt.Errorf("stdin token 为空")
		}
		if len(token) < 16 {
			return "", fmt.Errorf("stdin token 太短（至少 16 字符）")
		}
		return token, nil
	}
	if token := os.Getenv("WCD_TOKEN"); token != "" {
		return token, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "api-token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", err
	}
	log.Printf("未提供 token：已生成随机 token 并写入 %s（0600），API 请求需带 X-Token 头", path)
	return token, nil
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
	token, err := readToken(*tokenStdin)
	if err != nil {
		log.Fatal(err)
	}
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
		FFmpegManifestURL: os.Getenv("WCD_FFMPEG_MANIFEST"),
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatalf("API 端口监听失败: %v", err)
	}
	// Heal a previous crashed session: a leftover backup means the system
	// proxy may still point at a dead proxy. Restore before serving.
	if _, err := os.Stat(srv.SysProxyBackup); err == nil {
		if err := srv.RestoreAndStop(); err != nil {
			log.Printf("警告：还原上次残留的系统代理失败: %v（请手动检查系统代理设置）", err)
		} else {
			log.Printf("已还原上次异常退出残留的系统代理设置")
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

func cmdRepair(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "repair patch|restore|show")
		os.Exit(2)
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

func cmdCA(args []string) {
	caDir := filepath.Join(dataDir(), "ca")
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "ca ensure|remove|uninstall")
		os.Exit(2)
	}
	switch args[0] {
	case "ensure":
		ca, err := cert.EnsureCA(caDir)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("CA 证书:", ca.CertPath())
		fmt.Println("开始捕获时核心会自动安装信任；卸载用 wcd ca uninstall")
	case "remove", "uninstall":
		// Never EnsureCA here: uninstalling must not generate a fresh CA.
		// RemoveTrust works by common name; file removal is by path.
		var errs []string
		if args[0] == "uninstall" {
			// RemoveTrust is by common name and needs no CA material; a zero
			// CA avoids EnsureCA regenerating files just to delete them.
			if err := (&cert.CA{}).RemoveTrust(); err != nil {
				errs = append(errs, "移除系统信任失败: "+err.Error())
			}
			for _, name := range []string{"ca.crt", "ca.key"} {
				if err := os.Remove(filepath.Join(caDir, name)); err != nil && !os.IsNotExist(err) {
					errs = append(errs, err.Error())
				}
			}
		} else {
			for _, name := range []string{"ca.crt", "ca.key"} {
				if err := os.Remove(filepath.Join(caDir, name)); err != nil && !os.IsNotExist(err) {
					errs = append(errs, err.Error())
				}
			}
		}
		if len(errs) > 0 {
			log.Fatalf("CA %s 未完全成功: %s", args[0], strings.Join(errs, "；"))
		}
		if args[0] == "uninstall" {
			fmt.Println("系统信任与本地 CA 文件已删除")
		} else {
			fmt.Println("本地 CA 文件已删除（系统信任存储中的证书未动，卸载信任用 wcd ca uninstall）")
		}
	default:
		fmt.Fprintf(os.Stderr, "未知 ca 子命令: %s（应为 ensure|remove|uninstall）\n", args[0])
		os.Exit(2)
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
	return os.WriteFile(repairRecordPath(), b, 0o600)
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
	var failures []string
	step := func(name string, err error, note string) {
		if err != nil {
			failures = append(failures, name+": "+err.Error())
			fmt.Printf("[失败] %s: %v\n", name, err)
		} else {
			fmt.Printf("[完成] %s%s\n", name, note)
		}
	}

	// 1. System proxy: restore only when our backup exists.
	restoredProxy := false
	for _, dir := range candidateDataDirs() {
		backup := filepath.Join(dir, "sysproxy-backup.json")
		if _, err := os.Stat(backup); err != nil {
			continue
		}
		if err := proxy.RestoreSystemProxy(backup); err != nil {
			step("还原系统代理", err, "")
		} else {
			os.Remove(backup)
			restoredProxy = true
			step("还原系统代理", nil, "（已按备份还原）")
		}
	}
	if !restoredProxy && len(failures) == 0 {
		step("还原系统代理", nil, "（无本应用备份，无需还原，不盲清用户代理）")
	}

	// 2. CA trust: remove only when present (idempotent on re-run).
	switch present, known, _ := detect.TrustPresent(); {
	case known && !present:
		step("删除证书信任", nil, "（信任库中无本地 CA，无需删除）")
	case !known:
		// Linux etc.: InstallTrust never auto-installed there.
		step("删除证书信任", nil, "（当前系统未自动安装信任，无需删除）")
	default:
		step("删除证书信任", (&cert.CA{}).RemoveTrust(), "")
	}

	// 3. engineConfig compatibility mode.
	step("还原 engineConfig", cleanupEngineConfig(), "")

	if len(failures) > 0 {
		fmt.Fprintf(os.Stderr, "cleanup 未完全成功（%d 项失败），请按上方提示手动检查后重试\n", len(failures))
		os.Exit(1)
	}
	fmt.Println("cleanup 完成：系统代理、证书信任、engineConfig 均已还原或无需还原")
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
