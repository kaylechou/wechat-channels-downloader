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

	"wcd/internal/ffmpeg"
	"wcd/internal/repair"
)

// CACommonName must match the subject cert.EnsureCA generates; trust-store
// lookups are by this name (same as cert.RemoveTrust).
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
	FFmpegOK       bool       `json:"ffmpeg_ok"`
	FFmpegVersion  string     `json:"ffmpeg_version,omitempty"`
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
			}
		}
		r.CertTrusted, r.CertTrustCheck = checkTrust()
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

// checkTrust asks the OS trust store whether our CA is present. It returns
// nil when the platform has no query we trust, so callers show "未确认"
// instead of guessing. Presence in the user Root store (Windows) is trust;
// on macOS presence in the keychain search list is reported as such (the
// trust setting itself is set by InstallTrust with trustRoot).
func checkTrust() (*bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "windows":
		err := exec.CommandContext(ctx, "certutil", "-user", "-store", "Root", CACommonName).Run()
		v := err == nil
		if v {
			return &v, "certutil 当前用户 Root 存储中存在该证书"
		}
		return &v, "certutil 当前用户 Root 存储中未找到该证书"
	case "darwin":
		err := exec.CommandContext(ctx, "security", "find-certificate", "-c", CACommonName).Run()
		v := err == nil
		if v {
			return &v, "security 在钥匙串搜索列表中找到该证书（信任设置由安装时 trustRoot 决定）"
		}
		return &v, "security 在钥匙串搜索列表中未找到该证书"
	default:
		return nil, "当前系统无法自动核查证书信任状态"
	}
}

// TrustPresent queries the OS trust store for our CA by common name.
// known=false means this OS has no query we trust (callers must not treat
// that as either present or absent).
func TrustPresent() (present, known bool, detail string) {
	trusted, check := checkTrust()
	if trusted == nil {
		return false, false, check
	}
	return *trusted, true, check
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
