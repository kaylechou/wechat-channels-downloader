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
	CAExists       bool       `json:"ca_exists"`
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
	for _, p := range wechatCandidates() {
		if _, err := os.Stat(p); err == nil {
			r.WeChatFound = true
			r.WeChatPath = p
			break
		}
	}
	if r.WeChatFound {
		r.WeChatVersion = wechatVersion(r.WeChatPath)
		r.WeChatRunning = wechatRunning()
	}
	r.EngineConfig = repair.FindEngineConfig()
	if r.EngineConfig != "" {
		if v, err := repair.CurrentValue(r.EngineConfig); err == nil {
			r.HandleFinder = v
		}
	}
	switch {
	case r.HandleFinder != nil && !*r.HandleFinder:
		r.RenderPath = "web"
		r.RenderHint = "兼容模式（handleFinder=false，网页路径）"
	case r.HandleFinder != nil && *r.HandleFinder:
		r.RenderPath = "liteapp"
		r.RenderHint = "LiteApp 路径（handleFinder=true），捕获不到时可切换兼容模式"
	default:
		r.RenderHint = "未知（未找到 engineConfig 或字段未设置），以实际捕获结果为准"
	}
	caPath := filepath.Join(caDir, "ca.crt")
	if b, err := os.ReadFile(caPath); err == nil {
		r.CAExists = true
		if block, _ := pem.Decode(b); block != nil {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				exp := c.NotAfter
				r.CAExpiresAt = &exp
				r.CAExpired = time.Now().After(exp)
				constrained := len(c.PermittedDNSDomains) > 0
				r.CANameConstrained = &constrained
				if !constrained {
					r.CAWarning = "本地 CA 为旧版根证书（无域名约束，可继续使用）；如需受限根证书，请手动卸载信任后重新生成（wcd ca uninstall，再开始捕获重新安装），应用不会自动删除你的信任"
				}
			}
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
		v := err == nil
		if v {
			return &v, "certutil 当前用户 Root 存储中存在该指纹证书（已信任）"
		}
		return &v, "certutil 当前用户 Root 存储中未找到该指纹证书（未信任）"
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
		return false, true, "无本地 ca.crt，且 Root 存储中无同名证书"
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

func wechatVersion(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		// /Applications/WeChat.app/Contents/Info.plist
		b, err := os.ReadFile(filepath.Join(path, "Contents", "Info.plist"))
		if err != nil {
			return ""
		}
		return plistString(string(b), "CFBundleShortVersionString")
	case "windows":
		// FileVersion via PowerShell; path passed as argument, not interpolated
		// into the script, to avoid quoting/injection issues.
		out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive",
			"-Command", "(Get-Item -LiteralPath $args[0]).VersionInfo.FileVersion", path).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	default:
		return ""
	}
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

func wechatRunning() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "windows":
		out, err := exec.CommandContext(ctx, "tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/NH").Output()
		if err == nil && strings.Contains(string(out), "Weixin.exe") {
			return true
		}
		out, err = exec.CommandContext(ctx, "tasklist", "/FI", "IMAGENAME eq WeChat.exe", "/NH").Output()
		return err == nil && strings.Contains(string(out), "WeChat.exe")
	case "darwin":
		return exec.CommandContext(ctx, "pgrep", "-x", "WeChat").Run() == nil
	default:
		return false
	}
}

func wechatCandidates() []string {
	var out []string
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		out = append(out, filepath.Join(pf, "Tencent", "Weixin", "Weixin.exe"),
			filepath.Join(pf, "Tencent", "WeChat", "WeChat.exe"))
	}
	if pf := os.Getenv("ProgramFiles(x86)"); pf != "" {
		out = append(out, filepath.Join(pf, "Tencent", "WeChat", "WeChat.exe"))
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		out = append(out,
			"/Applications/WeChat.app",
			filepath.Join(home, "Applications", "WeChat.app"),
		)
	}
	return out
}
