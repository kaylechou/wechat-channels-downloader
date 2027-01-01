// Package rules loads capture rules (whitelist hosts, API path hints)
// that can be hot-updated independently of the app when WeChat changes.
//
// Security contract: a rule file is NEVER trusted without an Ed25519
// signature verified against a pinned public key. Load refuses a nil /
// wrong-length key instead of silently skipping verification, and every
// host pattern is validated against a hard-coded suffix allowlist so a
// (even correctly signed) rule file cannot widen MITM to e.g. "com" or
// "qq.com" as a whole.
package rules

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
)

type Rules struct {
	Version      int      `json:"version"`
	MITMHosts    []string `json:"mitm_hosts"`
	APIPathHints []string `json:"api_path_hints"`
	MediaHosts   []string `json:"media_hosts"`
	Notes        string   `json:"notes,omitempty"`
	Signature    string   `json:"signature,omitempty"` // base64 Ed25519 over canonical body
}

// PinnedPublicKey is the release-signing public key the shipped binary
// trusts for hot-updated rules. It is intentionally empty in source: the
// release build must pin the real key before rule hot-update can work.
// Until then LoadPinned fails closed and callers must fall back to
// Default() — never to unsigned rules.
var PinnedPublicKey ed25519.PublicKey

var mitmSuffixes = []string{"qq.com"}
var mediaSuffixes = []string{"qq.com", "qpic.cn", "qlogo.cn"}

func Default() *Rules {
	return &Rules{
		Version: 1,
		MITMHosts: []string{
			"channels.weixin.qq.com",
			"liteapp.weixin.qq.com",
			"finder.video.qq.com",
		},
		APIPathHints: []string{"feed", "detail", "finder", "channels", "object", "profile"},
		MediaHosts:   []string{"finder.video.qq.com", "video.qq.com"},
		Notes:        "内置默认规则 v1；微信改版后可热更新此文件",
	}
}

// NormalizeHost lower-cases a host[:port], strips brackets/trailing dot.
func NormalizeHost(hostport string) string {
	h := strings.TrimSpace(strings.ToLower(hostport))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return h
}

// HostMatchesPattern reports whether host equals pattern or is a subdomain
// of it. Patterns with fewer than two labels never match.
func HostMatchesPattern(host, pattern string) bool {
	host = NormalizeHost(host)
	pattern = NormalizeHost(pattern)
	if host == "" || pattern == "" || !strings.Contains(pattern, ".") {
		return false
	}
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}

func (r *Rules) IsMITMHost(host string) bool {
	if r == nil {
		return false
	}
	for _, h := range r.MITMHosts {
		if HostMatchesPattern(host, h) {
			return true
		}
	}
	return false
}

func (r *Rules) IsMediaHost(host string) bool {
	if r == nil {
		return false
	}
	for _, h := range r.MediaHosts {
		if HostMatchesPattern(host, h) {
			return true
		}
	}
	return false
}

func (r *Rules) LooksLikeAPI(path string) bool {
	if r == nil {
		return false
	}
	p := strings.ToLower(path)
	for _, hint := range r.APIPathHints {
		hint = strings.ToLower(strings.TrimSpace(hint))
		if hint != "" && strings.Contains(p, hint) {
			return true
		}
	}
	return false
}

// Validate enforces the host-pattern allowlist and sanity bounds.
func (r *Rules) Validate() error {
	if r == nil {
		return fmt.Errorf("规则为空")
	}
	if r.Version <= 0 || r.Version > 100000 {
		return fmt.Errorf("规则版本不合法: %d", r.Version)
	}
	if len(r.MITMHosts) == 0 || len(r.MITMHosts) > 32 {
		return fmt.Errorf("mitm_hosts 数量不合法: %d", len(r.MITMHosts))
	}
	if len(r.MediaHosts) > 32 || len(r.APIPathHints) > 32 {
		return fmt.Errorf("media_hosts/api_path_hints 数量不合法")
	}
	if len(r.Notes) > 4096 {
		return fmt.Errorf("规则 notes 过长")
	}
	for _, h := range r.MITMHosts {
		if err := validateHostPattern(h, mitmSuffixes, 4); err != nil {
			return fmt.Errorf("mitm_hosts %q 不合法: %w", h, err)
		}
	}
	for _, h := range r.MediaHosts {
		if err := validateHostPattern(h, mediaSuffixes, 3); err != nil {
			return fmt.Errorf("media_hosts %q 不合法: %w", h, err)
		}
	}
	for _, hint := range r.APIPathHints {
		if err := validateHint(hint); err != nil {
			return fmt.Errorf("api_path_hints %q 不合法: %w", hint, err)
		}
	}
	return nil
}

func validateHostPattern(h string, suffixes []string, minLabels int) error {
	if h != strings.ToLower(strings.TrimSpace(h)) {
		return fmt.Errorf("主机名必须小写且无空白")
	}
	if strings.ContainsAny(h, "*:/?#@[]_ \t\r\n\x00") || strings.HasSuffix(h, ".") || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return fmt.Errorf("主机名含非法字符")
	}
	if net.ParseIP(h) != nil {
		return fmt.Errorf("不允许 IP 作为规则主机")
	}
	labels := strings.Split(h, ".")
	// Strictly below an allowed root with enough labels: this stops
	// "com" / "qq.com" widening, and for MITM also "video.qq.com" /
	// "weixin.qq.com" (MITM patterns need >=4 labels, e.g.
	// finder.video.qq.com; media patterns >=3, e.g. video.qq.com).
	if len(labels) < minLabels || len(h) > 253 {
		return fmt.Errorf("主机名层级太浅，拒绝扩大范围")
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return fmt.Errorf("主机名标签不合法")
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("主机名标签含非法字符")
			}
		}
	}
	for _, suf := range suffixes {
		if strings.HasSuffix(h, "."+suf) {
			return nil
		}
	}
	return fmt.Errorf("主机不在允许的域名根之下 %v", suffixes)
}

func validateHint(hint string) error {
	if hint == "" || len(hint) > 64 {
		return fmt.Errorf("提示词长度不合法")
	}
	for _, c := range hint {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '/' || c == '_' || c == '-') {
			return fmt.Errorf("提示词含非法字符")
		}
	}
	return nil
}

// Load reads rules from path and REQUIRES a valid pinned public key:
// a nil or wrong-length key is an error, never a skipped verification.
func Load(path string, pubKey ed25519.PublicKey) (*Rules, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("规则验签公钥未钉住或长度不合法（%d 字节），拒绝加载未验签规则", len(pubKey))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) > 1<<20 {
		return nil, fmt.Errorf("规则文件过大")
	}
	var r Rules
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("规则文件含多余内容")
	}
	if err := r.Verify(pubKey); err != nil {
		return nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// LoadPinned loads rules verified against PinnedPublicKey, failing closed
// when no key has been pinned into the build.
func LoadPinned(path string) (*Rules, error) {
	if len(PinnedPublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("本构建未钉住规则验签公钥，拒绝热更新规则（请使用内置规则）")
	}
	return Load(path, PinnedPublicKey)
}

func (r *Rules) canonical() []byte {
	cp := *r
	cp.Signature = ""
	b, _ := json.Marshal(cp)
	return b
}

func (r *Rules) Sign(priv ed25519.PrivateKey) {
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, r.canonical()))
}

func (r *Rules) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("规则验签公钥长度不合法，拒绝加载")
	}
	if r == nil || r.Signature == "" {
		return fmt.Errorf("规则无签名，拒绝加载")
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, r.canonical(), sig) {
		return fmt.Errorf("规则签名校验失败，拒绝加载")
	}
	return nil
}
