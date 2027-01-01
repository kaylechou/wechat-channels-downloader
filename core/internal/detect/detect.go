// Package detect reports the local environment: OS, WeChat install and
// version, engineConfig render path, CA presence/expiry/trust, and FFmpeg
// availability. Field names here are the single source of truth shared with
// the Qt UI (wechat_found/wechat_version, render_path, proxy_running/
// proxy_addr, ca_exists/cert_trusted); the API layer fills proxy/capture
// state on top of this report.
package detect

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"wcd/internal/cert"
	"wcd/internal/ffmpeg"
	"wcd/internal/repair"
)

// CACommonName must match the subject cert.EnsureCA generates. It is only
// a fallback label for leftover-entry detection when no local ca.crt
// exists to fingerprint; normal trust checks are by SHA-1 fingerprint
// (same identity cert.RemoveTrust deletes), never by name alone.
const CACommonName = "WCD Local CA (WeChat Channels Downloader)"

type Report struct {
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	WeChatFound   bool   `json:"wechat_found"`
	WeChatVersion string `json:"wechat_version,omitempty"` // "" = found but version unreadable
	WeChatPath    string `json:"wechat_path,omitempty"`
	WeChatRunning bool   `json:"wechat_running"`
	EngineConfig  string `json:"engine_config,omitempty"`
	HandleFinder  *bool  `json:"handle_finder,omitempty"`
	// RenderPath is the machine-readable value: "web" | "liteapp" | "unknown".
	RenderPath string `json:"render_path"`
	RenderHint string `json:"render_hint"`
	// CAExists only says the local CA files exist. CertTrusted is separate:
	// nil = trust could not be determined on this OS, never report it as
	// trusted. CertTrustKnown mirrors (CertTrusted != nil) for simple UIs.
	CAExists bool `json:"ca_exists"`
	// CAExpired means the local CA is not currently valid (past
	// NotAfter or before NotBefore); either way it must not show green.
	CAExpired      bool       `json:"ca_expired"`
	CAExpiresAt    *time.Time `json:"ca_expires_at,omitempty"`
	CertTrusted    *bool      `json:"cert_trusted,omitempty"`
	CertTrustKnown bool       `json:"cert_trust_known"`
	CertTrustCheck string     `json:"cert_trust_check,omitempty"`
	// CANameConstrained: nil = no local CA parsed. False = legacy root
	// without NameConstraints (still usable; rotation is the user's
	// explicit choice, never automatic). CAWarning explains that case.
	CANameConstrained *bool  `json:"ca_name_constrained,omitempty"`
	CAWarning         string `json:"ca_warning,omitempty"`
	FFmpegOK          bool   `json:"ffmpeg_ok"`
	FFmpegVersion     string `json:"ffmpeg_version,omitempty"`
	// Filled by the API layer (live server state), not by Run.
	ProxyRunning   bool      `json:"proxy_running"`
	ProxyAddr      string    `json:"proxy_addr,omitempty"`
	SystemProxySet bool      `json:"system_proxy_set"`
	Capturing      bool      `json:"capturing"`
	CaptureHits    int       `json:"capture_hits"`
	LastCaptureAt  time.Time `json:"last_capture_at,omitempty"`
	CheckedAt      time.Time `json:"checked_at"`
}

func Run(caDir string, ff *ffmpeg.Tool) Report {
	r := Report{OS: runtime.GOOS, Arch: runtime.GOARCH, CheckedAt: time.Now(), RenderPath: "unknown"}
	r.WeChatFound, r.WeChatPath, r.WeChatRunning = detectWeChat()
	if r.WeChatFound {
		r.WeChatVersion = wechatVersion(r.WeChatPath)
	}
	r.EngineConfig = repair.FindEngineConfig()
	var hfErr error
	if r.EngineConfig != "" {
		if v, err := repair.CurrentValue(r.EngineConfig); err == nil {
			r.HandleFinder = v
		} else {
			hfErr = err
		}
	}
	r.RenderPath, r.RenderHint = classifyRenderPath(r.EngineConfig, r.HandleFinder, hfErr)
	caPath := filepath.Join(caDir, "ca.crt")
	// ca_exists is existence of ca.crt (same definition the API layer's
	// state snapshot uses), not readability: a present-but-unreadable
	// or corrupt cert must not report "未生成/未信任" (false negative),
	// it reports exists + trust unknown + a warning.
	if _, err := os.Stat(caPath); err == nil {
		r.CAExists = true
		parsed := false
		if b, err := os.ReadFile(caPath); err == nil {
			if block, _ := pem.Decode(b); block != nil {
				if c, err := x509.ParseCertificate(block.Bytes); err == nil {
					parsed = true
					exp := c.NotAfter
					r.CAExpiresAt = &exp
					now := time.Now()
					// CAExpired means "not currently valid": expired
					// or not yet valid (clock skew) both make the
					// cert unusable, neither may show green.
					r.CAExpired = now.After(exp) || now.Before(c.NotBefore)
					if now.Before(c.NotBefore) {
						r.CAWarning = appendWarning(r.CAWarning,
							"本地 CA 尚未生效（请核对系统时间）")
					}
					constrained := len(c.PermittedDNSDomains) > 0
					r.CANameConstrained = &constrained
					if !constrained {
						r.CAWarning = appendWarning(r.CAWarning,
							"本地 CA 为旧版根证书（无域名约束，可继续使用）；如需受限根证书，请手动卸载信任后重新生成（wcd ca uninstall，再开始捕获重新安装），应用不会自动删除你的信任")
					}
				}
			}
		}
		if !parsed {
			r.CAWarning = appendWarning(r.CAWarning,
				"本地 ca.crt 存在但无法解析，证书不可用、信任状态未知；请重新生成 CA")
		}
		if _, err := os.Stat(filepath.Join(caDir, "ca.key")); err != nil {
			r.CAWarning = appendWarning(r.CAWarning,
				"本地 CA 不完整：ca.crt 存在但 ca.key 缺失，无法签发证书；请重新生成 CA")
		}
		r.CertTrusted, r.CertTrustCheck = checkTrust(caDir)
		r.CertTrustKnown = r.CertTrusted != nil
	} else {
		f := false
		r.CertTrusted = &f
		r.CertTrustKnown = true
		r.CertTrustCheck = "本地 CA 文件不存在，未安装信任"
	}
	if ff != nil && ff.Available() {
		r.FFmpegOK = true
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if v, err := ff.Version(ctx); err == nil {
			r.FFmpegVersion = v
		}
		cancel()
	}
	return r
}

func appendWarning(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "；" + add
}

// classifyRenderPath maps engineConfig state to render_path/render_hint.
// Honesty rule: only an explicit handleFinder value determines the
// path. handleFinder unset is NOT proof of LiteApp — the docs only
// establish that setting it false forces the web path and that the
// LiteApp rollout is server-side grayscale per account/machine, so an
// unset field can still render via web. Unset/unreadable/not-found all
// stay "unknown" (grey) with an actionable hint; the path to green is
// switching to compatibility mode (handleFinder=false, UI menu),
// restarting WeChat, and re-detecting — never a guessed green.
func classifyRenderPath(engineConfig string, handleFinder *bool, readErr error) (string, string) {
	switch {
	case handleFinder != nil && !*handleFinder:
		return "web", "兼容模式（handleFinder=false，网页路径）"
	case handleFinder != nil && *handleFinder:
		return "liteapp", "LiteApp 路径（handleFinder=true，可能捕获不到）；可在菜单切换兼容模式（handleFinder=false），重启微信后重新检测"
	case readErr != nil:
		return "unknown", "已找到 engineConfig.json 但读取失败（" + readErr.Error() +
			"），渲染路径未知；开始捕获后以实际捕获为准，捕获不到可在菜单切换兼容模式（handleFinder=false）后重启微信再检测"
	case engineConfig != "":
		return "unknown", "已找到 engineConfig.json 但 handleFinder 未设置（微信默认行为，是否 LiteApp 由服务端灰度决定、无法仅凭配置确定）；开始捕获后以实际捕获为准，捕获不到可在菜单切换兼容模式（handleFinder=false）后重启微信再检测"
	default:
		return "unknown", "未找到 engineConfig.json（已搜索 AppData 与 Documents 下的微信数据目录），渲染路径未知；请先启动微信登录并打开一次视频号再检测，开始捕获后以实际捕获为准"
	}
}

// runCmd is a var so tests can feed canned trust-store output. Canned
// output proves parsing only, never real Windows/macOS store behaviour.
var runCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// goos is a var so tests can exercise each platform's query/parsing.
var goos = runtime.GOOS

// checkTrust asks the OS trust store whether the exact local CA (by SHA-1
// fingerprint of ca.crt, not by common name) is trusted. It returns nil
// (unknown) whenever the state cannot be established — callers show
// "未确认" instead of guessing. Windows: presence of that thumbprint in
// the current-user Root store is trust. macOS: keychain presence alone is
// NOT trust, so the fingerprint must be present AND dump-trust-settings
// must show a trust-root setting for it; anything ambiguous is unknown.
func checkTrust(caDir string) (*bool, string) {
	tp, err := cert.FingerprintOfCertFile(filepath.Join(caDir, "ca.crt"))
	if err != nil {
		return nil, "无可解析的本地 ca.crt，无法按指纹核查信任状态"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	switch goos {
	case "windows":
		_, err := runCmd(ctx, "certutil", "-user", "-store", "Root", tp)
		if err == nil {
			v := true
			return &v, "certutil 当前用户 Root 存储中存在该指纹证书（已信任）"
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			v := false
			return &v, "certutil 当前用户 Root 存储中未找到该指纹证书（未信任）"
		}
		// certutil itself could not run: unknown, never guessed.
		return nil, "certutil 执行失败，信任状态未知: " + err.Error()
	case "darwin":
		return checkTrustDarwin(ctx, tp)
	default:
		return nil, "当前系统无法自动核查证书信任状态"
	}
}

func checkTrustDarwin(ctx context.Context, tp string) (*bool, string) {
	out, err := runCmd(ctx, "security", "find-certificate", "-a", "-Z")
	if err != nil {
		return nil, "security 查询钥匙串失败，信任状态未知"
	}
	if !keychainHasFingerprint(string(out), tp) {
		v := false
		return &v, "security 钥匙串中未找到该指纹证书（未信任）"
	}
	// Present in keychain != trusted. dump-trust-settings lists user trust
	// settings by cert name (no fingerprint), so combine: fingerprint
	// present (above) + exactly one trust entry for our CN granting
	// trustRoot/trustAsRoot. Zero entries = present but not trusted;
	// multiple/ambiguous = unknown, never guessed.
	dump, err := runCmd(ctx, "security", "dump-trust-settings")
	if err != nil {
		return nil, "证书在钥匙串中，但 security dump-trust-settings 失败，信任状态未知"
	}
	found, trusted, ambiguous := parseTrustSettings(string(dump), CACommonName)
	switch {
	case ambiguous:
		return nil, "证书在钥匙串中，但信任设置条目不唯一，信任状态未知（请在钥匙串访问中核对）"
	case found && trusted:
		v := true
		return &v, "security 钥匙串中存在该指纹证书且信任设置为 trustRoot（已信任）"
	case found:
		v := false
		return &v, "证书在钥匙串中，但信任设置不是 trustRoot（未信任）"
	default:
		v := false
		return &v, "证书在钥匙串中，但无用户信任设置（未信任）"
	}
}

// keychainHasFingerprint reports whether `security find-certificate -a -Z`
// output contains the SHA-1 thumbprint (it prints "SHA-1 hash: XXXX...").
func keychainHasFingerprint(out, tp string) bool {
	return strings.Contains(strings.ToUpper(out), strings.ToUpper(tp))
}

// parseTrustSettings scans `security dump-trust-settings` output for
// entries headed "Cert N: <name>". found = an entry for cn exists;
// trusted = its settings include trustRoot/trustAsRoot and no deny;
// ambiguous = more than one entry for cn (name-only output cannot tell
// which fingerprint each belongs to).
func parseTrustSettings(out, cn string) (found, trusted, ambiguous bool) {
	entries := 0
	inOurs := false
	grant, deny := false, false
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Cert ") && strings.Contains(trimmed, ":") {
			if inOurs {
				entries++
			}
			name := strings.TrimSpace(trimmed[strings.Index(trimmed, ":")+1:])
			inOurs = name == cn
			if inOurs {
				grant, deny = false, false
			}
			continue
		}
		if !inOurs {
			continue
		}
		if strings.Contains(trimmed, "kSecTrustResultTrustRoot") ||
			strings.Contains(trimmed, "kSecTrustResultTrustAsRoot") {
			grant = true
		}
		if strings.Contains(trimmed, "kSecTrustResultDeny") {
			deny = true
		}
	}
	if inOurs {
		entries++
	}
	if entries == 0 {
		return false, false, false
	}
	if entries > 1 {
		return true, false, true
	}
	return true, grant && !deny, false
}

// TrustPresentIn queries the OS trust store for the CA in caDir by
// fingerprint. known=false means the state could not be established
// (callers must not treat that as either present or absent). When ca.crt
// is missing entirely there is no fingerprint; then, and only then, a
// common-name presence query is used to detect a leftover entry — the
// detail string says so, because a same-CN entry may not be ours.
func TrustPresentIn(caDir string) (present, known bool, detail string) {
	if _, err := cert.FingerprintOfCertFile(filepath.Join(caDir, "ca.crt")); err != nil {
		return trustPresentByNameFallback()
	}
	trusted, check := checkTrust(caDir)
	if trusted == nil {
		return false, false, check
	}
	return *trusted, true, check
}

func trustPresentByNameFallback() (present, known bool, detail string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	switch goos {
	case "windows":
		_, err := runCmd(ctx, "certutil", "-user", "-store", "Root", CACommonName)
		if err == nil {
			return true, true, "无本地 ca.crt 可算指纹；按名称在 Root 存储中发现同名证书（可能为残留信任，需手动核对删除）"
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return false, true, "无本地 ca.crt，且 Root 存储中无同名证书"
		}
		return false, false, "certutil 执行失败，无法核查残留信任: " + err.Error()
	case "darwin":
		_, err := runCmd(ctx, "security", "find-certificate", "-c", CACommonName)
		if err == nil {
			return true, true, "无本地 ca.crt 可算指纹；按名称在钥匙串中发现同名证书（可能为残留信任，需手动核对删除）"
		}
		return false, true, "无本地 ca.crt，且钥匙串中无同名证书"
	default:
		return false, false, "当前系统无法自动核查证书信任状态"
	}
}

// TrustPresent is TrustPresentIn for the default data dir
// (WCD_DATA_DIR or ~/.wcd). Prefer TrustPresentIn with an explicit dir.
func TrustPresent() (present, known bool, detail string) {
	dir := os.Getenv("WCD_DATA_DIR")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".wcd")
	}
	return TrustPresentIn(filepath.Join(dir, "ca"))
}

// wechatVersion reads the client version without PowerShell. Windows:
// pure-Go PE version-resource parse of the executable itself (the old
// `powershell -Command "...$args[0]..." <path>` never received the
// path — powershell.exe -Command does not populate $args — so the
// version was always empty), falling back to the Uninstall registry
// DisplayVersion when the resource is unreadable. macOS: Info.plist
// short version, falling back to the build version.
func wechatVersion(path string) string {
	switch goos {
	case "darwin":
		// /Applications/WeChat.app/Contents/Info.plist
		b, err := os.ReadFile(filepath.Join(path, "Contents", "Info.plist"))
		if err != nil {
			return ""
		}
		if v := cleanVersion(plistString(string(b), "CFBundleShortVersionString")); v != "" {
			return v
		}
		return cleanVersion(plistString(string(b), "CFBundleVersion"))
	case "windows":
		if v := peFileVersion(path); v != "" {
			return v
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return wechatVersionFromRegistry(ctx, path)
	default:
		return ""
	}
}

// wechatUninstallKeys lists Uninstall registry keys for the given
// client names, per-user before machine, 64-bit view before WOW6432.
func wechatUninstallKeys(names []string) []string {
	var keys []string
	for _, name := range names {
		for _, hive := range []string{`HKCU\SOFTWARE`, `HKLM\SOFTWARE`, `HKLM\SOFTWARE\WOW6432Node`} {
			keys = append(keys, hive+`\Microsoft\Windows\CurrentVersion\Uninstall\`+name)
		}
	}
	return keys
}

// wechatVersionFromRegistry is the DisplayVersion fallback when the
// executable's version resource cannot be read. Keys for the client
// matching the executable name are tried first so a leftover entry
// for the other client (WeChat 3.x vs Weixin 4.x) cannot supply the
// wrong version.
func wechatVersionFromRegistry(ctx context.Context, exePath string) string {
	names := []string{"Weixin", "微信", "WeChat"}
	if strings.EqualFold(windowsBase(exePath), "WeChat.exe") {
		names = []string{"WeChat", "微信", "Weixin"}
	}
	for _, key := range wechatUninstallKeys(names) {
		out, err := runCmd(ctx, "reg", "query", key)
		if err != nil {
			continue
		}
		if v := displayVersionFromRegOutput(string(out)); v != "" {
			return v
		}
	}
	return ""
}

// displayVersionFromRegOutput extracts a plausible DisplayVersion from
// one `reg query` Uninstall output. When DisplayName is present it
// must actually name WeChat/微信, so an unrelated product reusing the
// key name cannot supply a version.
func displayVersionFromRegOutput(out string) string {
	byName := map[string]string{}
	for _, v := range parseRegValues(out) {
		if _, dup := byName[v.Name]; !dup {
			byName[v.Name] = v.Value
		}
	}
	if dn, ok := byName["DisplayName"]; ok {
		lower := strings.ToLower(dn)
		if !strings.Contains(dn, "微信") &&
			!strings.Contains(lower, "wechat") &&
			!strings.Contains(lower, "weixin") {
			return ""
		}
	}
	return cleanVersion(byName["DisplayVersion"])
}

// plistString extracts <key>NAME</key><string>VALUE</string> from an XML plist.
func plistString(plist, key string) string {
	i := strings.Index(plist, "<key>"+key+"</key>")
	if i < 0 {
		return ""
	}
	rest := plist[i:]
	open := strings.Index(rest, "<string>")
	close := strings.Index(rest, "</string>")
	if open < 0 || close < 0 || close < open {
		return ""
	}
	return strings.TrimSpace(rest[open+len("<string>") : close])
}

// fileExists is a var so tests can fake the filesystem for Windows paths
// on any host. Canned existence proves orchestration/parsing only, never
// real Windows behaviour.
var fileExists = func(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// detectWeChat reports whether WeChat is installed, where, and whether it
// is running. Running is probed independently of found: a running client
// whose install dir is not in a well-known place (e.g. installed on D:)
// must still report wechat_running=true, and its process path then also
// proves the install location. Lookup order on Windows: running process
// path (authoritative, covers custom install dirs), registry (App Paths /
// Tencent / Uninstall, HKCU+HKLM incl. WOW6432Node), well-known dirs.
func detectWeChat() (found bool, path string, running bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch goos {
	case "windows":
		paths, runningNow := wechatProcessPaths(ctx)
		running = runningNow
		for _, p := range paths {
			if isWeChatExePath(p) {
				// The running process's own path is authoritative;
				// trust it even if Stat is denied for that path.
				return true, p, running
			}
		}
		if !running {
			// PowerShell may be unavailable/blocked, or the process
			// path hidden; tasklist still proves "running".
			running = wechatRunningTasklist(ctx)
		}
		if p := wechatFromRegistry(ctx); p != "" {
			return true, p, running
		}
	case "darwin":
		running = wechatRunningDarwin(ctx)
	}
	for _, p := range wechatCandidates() {
		if fileExists(p) {
			return true, p, running
		}
	}
	return false, "", running
}

// wechatProcessPaths asks PowerShell for the Weixin/WeChat processes as
// "Name|Path" lines. The name is included so a process whose Path is
// hidden (access denied) still proves running=true.
func wechatProcessPaths(ctx context.Context) (paths []string, running bool) {
	out, err := runCmd(ctx, "powershell", "-NoProfile", "-NonInteractive",
		"-Command", "Get-Process -Name Weixin,WeChat -ErrorAction SilentlyContinue | ForEach-Object { $_.ProcessName + '|' + $_.Path }")
	if err != nil {
		return nil, false
	}
	return parseProcessPaths(string(out))
}

// parseProcessPaths parses "Name|Path" lines from wechatProcessPaths.
func parseProcessPaths(out string) (paths []string, running bool) {
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		name, p, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if !strings.EqualFold(name, "Weixin") && !strings.EqualFold(name, "WeChat") {
			continue
		}
		running = true
		p = strings.Trim(strings.TrimSpace(p), `"`)
		if p != "" && !seen[strings.ToLower(p)] {
			seen[strings.ToLower(p)] = true
			paths = append(paths, p)
		}
	}
	return paths, running
}

func wechatRunningTasklist(ctx context.Context) bool {
	for _, exe := range []string{"Weixin.exe", "WeChat.exe"} {
		out, err := runCmd(ctx, "tasklist", "/FI", "IMAGENAME eq "+exe, "/NH")
		if err == nil && strings.Contains(string(out), exe) {
			return true
		}
	}
	return false
}

func wechatRunningDarwin(ctx context.Context) bool {
	_, err := runCmd(ctx, "pgrep", "-x", "WeChat")
	return err == nil
}

// wechatRegistryKeys lists the registry keys that can reveal a custom
// (non-ProgramFiles) install dir, most authoritative first: App Paths
// (per-user, machine, 32-bit view), Tencent's own keys, then the
// Uninstall entries. Queries stop at the first key yielding an existing
// executable, so the full list only runs when WeChat is truly absent.
func wechatRegistryKeys() []string {
	var keys []string
	for _, exe := range []string{"Weixin.exe", "WeChat.exe"} {
		for _, hive := range []string{`HKCU\SOFTWARE`, `HKLM\SOFTWARE`, `HKLM\SOFTWARE\WOW6432Node`} {
			keys = append(keys, hive+`\Microsoft\Windows\CurrentVersion\App Paths\`+exe)
		}
	}
	keys = append(keys,
		`HKCU\SOFTWARE\Tencent\Weixin`,
		`HKCU\SOFTWARE\Tencent\WeChat`,
		`HKLM\SOFTWARE\Tencent\Weixin`,
		`HKLM\SOFTWARE\WOW6432Node\Tencent\Weixin`,
		`HKLM\SOFTWARE\WOW6432Node\Tencent\WeChat`,
	)
	keys = append(keys, wechatUninstallKeys([]string{"Weixin", "WeChat", "微信"})...)
	return keys
}

// wechatFromRegistry returns the first registry-derived candidate path
// that exists on disk, or "". Stale entries (deleted custom installs)
// are skipped by the existence check.
func wechatFromRegistry(ctx context.Context) string {
	for _, key := range wechatRegistryKeys() {
		out, err := runCmd(ctx, "reg", "query", key)
		if err != nil {
			continue
		}
		for _, cand := range registryCandidates(string(out)) {
			if fileExists(cand) {
				return cand
			}
		}
	}
	return ""
}

type regValue struct {
	Name  string
	Type  string
	Value string
}

var regValueTypes = map[string]bool{
	"REG_SZ": true, "REG_EXPAND_SZ": true, "REG_MULTI_SZ": true,
	"REG_DWORD": true, "REG_QWORD": true, "REG_BINARY": true, "REG_NONE": true,
}

// parseRegValues parses `reg query <key>` output lines of the form
// "    <name>    REG_SZ    <value with possible spaces>".
func parseRegValues(out string) []regValue {
	var vals []regValue
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "HKEY_") {
			continue
		}
		// The type token is the first REG_* word; the name precedes it
		// and the value (which may contain spaces) follows it.
		for i := 0; i+4 < len(trimmed); i++ {
			if trimmed[i:i+4] != "REG_" || (i > 0 && trimmed[i-1] != ' ' && trimmed[i-1] != '\t') {
				continue
			}
			rest := trimmed[i:]
			typ := rest
			if j := strings.IndexAny(rest, " \t"); j >= 0 {
				typ = rest[:j]
			}
			if !regValueTypes[typ] {
				continue
			}
			vals = append(vals, regValue{
				Name:  strings.TrimSpace(trimmed[:i]),
				Type:  typ,
				Value: strings.TrimSpace(rest[len(typ):]),
			})
			break
		}
	}
	return vals
}

// registryCandidates turns one `reg query` output into candidate WeChat
// executable paths, most specific value first. Only path-like values of
// known install-location value names are considered.
func registryCandidates(out string) []string {
	byName := map[string]string{}
	for _, v := range parseRegValues(out) {
		if _, dup := byName[v.Name]; !dup {
			byName[v.Name] = v.Value
		}
	}
	var cands []string
	seen := map[string]bool{}
	for _, name := range []string{"(Default)", "DisplayIcon", "InstallPath", "InstallLocation", "UninstallString", "Path"} {
		raw, ok := byName[name]
		if !ok {
			continue
		}
		for _, cand := range expandWindowsCandidate(raw) {
			if !seen[strings.ToLower(cand)] {
				seen[strings.ToLower(cand)] = true
				cands = append(cands, cand)
			}
		}
	}
	return cands
}

// expandWindowsCandidate expands one registry path value (executable,
// uninstaller, or install directory) into candidate WeChat executable
// paths using Windows separators regardless of the host OS, so parsing
// is testable anywhere. Non-path values yield nil.
func expandWindowsCandidate(raw string) []string {
	p := cleanWindowsPathValue(expandWindowsEnv(strings.TrimSpace(raw), os.Getenv))
	if !looksLikeWindowsPath(p) {
		return nil
	}
	if isWeChatExePath(p) {
		return []string{p}
	}
	if strings.HasSuffix(strings.ToLower(p), ".exe") {
		// e.g. UninstallString pointing at the uninstaller next to the
		// client executable.
		dir := windowsDir(p)
		return []string{windowsJoin(dir, "Weixin.exe"), windowsJoin(dir, "WeChat.exe")}
	}
	// Directory-ish: the install dir itself, a Tencent parent, or a
	// drive/program-files parent of Tencent\<client>.
	return []string{
		windowsJoin(p, "Weixin.exe"),
		windowsJoin(p, "WeChat.exe"),
		windowsJoin(p, "Weixin", "Weixin.exe"),
		windowsJoin(p, "WeChat", "WeChat.exe"),
		windowsJoin(p, "Tencent", "Weixin", "Weixin.exe"),
		windowsJoin(p, "Tencent", "WeChat", "WeChat.exe"),
	}
}

// cleanWindowsPathValue strips quoting, trailing arguments, and the
// ",<icon index>" suffix of DisplayIcon values.
func cleanWindowsPathValue(p string) string {
	if strings.HasPrefix(p, `"`) {
		if end := strings.Index(p[1:], `"`); end >= 0 {
			return p[1 : 1+end]
		}
		return strings.Trim(p, `"`)
	}
	// Anything after the .exe boundary is an icon index (",0") or
	// arguments; the executable path ends there. This also covers
	// unquoted paths containing spaces.
	if i := strings.Index(strings.ToLower(p), ".exe"); i >= 0 {
		return p[:i+4]
	}
	return p
}

// expandWindowsEnv expands %NAME% references (REG_EXPAND_SZ values).
// Unknown names are left literal so the path check can reject them.
func expandWindowsEnv(s string, getenv func(string) string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "%")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		j := strings.Index(s[i+1:], "%")
		if j < 0 {
			b.WriteString(s)
			return b.String()
		}
		name := s[i+1 : i+1+j]
		b.WriteString(s[:i])
		if v := getenv(name); v != "" && name != "" {
			b.WriteString(v)
		} else {
			b.WriteString("%" + name + "%")
		}
		s = s[i+1+j+1:]
	}
}

func looksLikeWindowsPath(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return len(p) > 2
	}
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z')
}

func isWeChatExePath(p string) bool {
	base := strings.ToLower(windowsBase(p))
	return base == "weixin.exe" || base == "wechat.exe"
}

func windowsBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func windowsDir(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i > 0 {
		return p[:i]
	}
	return p
}

func windowsJoin(dir string, elems ...string) string {
	out := strings.TrimRight(dir, `\/`)
	for _, e := range elems {
		out += `\` + e
	}
	return out
}

func wechatCandidates() []string {
	var out []string
	if goos != "darwin" {
		for _, env := range []string{"ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"} {
			if pf := os.Getenv(env); pf != "" {
				out = append(out,
					filepath.Join(pf, "Tencent", "Weixin", "Weixin.exe"),
					filepath.Join(pf, "Tencent", "WeChat", "WeChat.exe"))
			}
		}
		for _, env := range []string{"LOCALAPPDATA", "APPDATA"} {
			if la := os.Getenv(env); la != "" {
				out = append(out,
					filepath.Join(la, "Tencent", "Weixin", "Weixin.exe"),
					filepath.Join(la, "Tencent", "WeChat", "WeChat.exe"))
			}
		}
	}
	if goos != "windows" {
		out = append(out, "/Applications/WeChat.app", "/Applications/Weixin.app")
		if home, _ := os.UserHomeDir(); home != "" {
			out = append(out,
				filepath.Join(home, "Applications", "WeChat.app"),
				filepath.Join(home, "Applications", "Weixin.app"),
			)
		}
	}
	return out
}
