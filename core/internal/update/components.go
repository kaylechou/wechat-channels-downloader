package update

// Component update manifest: the Seal-style "component packages" page data.
//
// Trust model (audit P1: the old FFmpeg update trusted a sha256 served from
// the same origin as the binary, which proves nothing):
//   - The manifest is the trust anchor. It is fetched from the authoritative
//     source (GitHub Releases) and, once a release signing key exists, must
//     carry a valid Ed25519 signature against PinnedManifestPubKey below.
//   - Mirrors (Enzonic, pluwen) are transport only: they serve the same
//     bytes, and the sha256 inside the manifest decides acceptance. A mirror
//     can be slow or wrong, never authoritative.
//   - Bundled components additionally pin their archive sha256 in the repo
//     (packaging/components.lock.json), reviewed by a human before commit.
//
// Until PinnedManifestPubKey is filled in (key generated offline by the
// maintainer, private half never in the repo), ParseManifest fails
// closed: online manifest updates are refused outright (DECISIONS.md
// 定案「发布公钥未钉 = fail-closed」), never accepted unsigned on the
// strength of HTTPS alone. The single exception is explicit developer
// mode: WCD_ALLOW_UNSIGNED_MANIFEST=1 in the environment (default off,
// for local development/testing only — a shipped build must never set
// it, and it must never be used to pass off a test key as the release
// key). See packaging/COMPONENTS.md.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
	"time"
)

// PinnedManifestPubKey is the base64 Ed25519 public key that must sign
// component manifests. Empty = signing key not yet generated; manifests
// are then refused (fail-closed) unless developer mode is explicitly on.
const PinnedManifestPubKey = ""

// AllowUnsignedManifestEnv is the explicit developer-mode opt-in that
// lets ParseManifest accept an unsigned manifest while no release key
// is pinned. Only the exact value "1" enables it.
const AllowUnsignedManifestEnv = "WCD_ALLOW_UNSIGNED_MANIFEST"

// pinnedManifestPubKey is the key ParseManifest enforces. It is a var
// (not the const directly) so tests in this package can pin a throwaway
// key; production code never reassigns it.
var pinnedManifestPubKey = PinnedManifestPubKey

func allowUnsignedManifest() bool {
	return os.Getenv(AllowUnsignedManifestEnv) == "1"
}

// UpdatePolicy is the per-component automatic-update type shown in the UI
// (like Seal's 自动更新类型): off / notify / auto.
type UpdatePolicy string

const (
	PolicyOff    UpdatePolicy = "off"
	PolicyNotify UpdatePolicy = "notify"
	PolicyAuto   UpdatePolicy = "auto"
)

func (p UpdatePolicy) Valid() bool {
	return p == PolicyOff || p == PolicyNotify || p == PolicyAuto
}

// ComponentAsset is one downloadable archive for one platform/arch.
type ComponentAsset struct {
	Platform string   `json:"platform"` // windows | darwin | linux
	Arch     string   `json:"arch"`     // amd64 | arm64
	URLs     []string `json:"urls"`     // ordered: authoritative first, mirrors after
	SHA256   string   `json:"sha256"`   // of the archive, from the manifest (trust anchor)
	Size     int64    `json:"size_bytes"`
	// MaxBytes caps the download even if Size lies; 0 = use DefaultMaxBytes.
	MaxBytes int64  `json:"max_bytes,omitempty"`
	Archive  string `json:"archive"` // zip | tar.gz | tar.xz | raw
	// Extract maps archive member path -> destination relative path.
	// Only listed members are extracted; everything else is ignored.
	Extract map[string]string `json:"extract"`
	// SmokeArgs is run against the first extracted executable after hash
	// verification and before the atomic swap, e.g. ["-version"].
	SmokeArgs []string `json:"smoke_args,omitempty"`
	// SmokeContains, if set, must appear in the smoke output (version pin).
	SmokeContains string `json:"smoke_contains,omitempty"`
	// ExtraAssets are additional archives of the same component for the
	// same platform/arch (Mac FFmpeg ships ffmpeg and ffprobe as two
	// separate zips). Each carries its own pinned hash and is
	// downloaded, verified and extracted into the same component dir;
	// extract destinations must not collide with the main archive's.
	ExtraAssets []ComponentExtraAsset `json:"extra_assets,omitempty"`
}

// ComponentExtraAsset is one additional archive of a ComponentAsset.
type ComponentExtraAsset struct {
	URLs     []string          `json:"urls"`
	SHA256   string            `json:"sha256"`
	Size     int64             `json:"size_bytes"`
	MaxBytes int64             `json:"max_bytes,omitempty"`
	Archive  string            `json:"archive"` // zip | raw
	Extract  map[string]string `json:"extract"`
}

// Component is one row of the component-packages page.
type Component struct {
	ID       string `json:"id"` // app | ffmpeg | aria2c | rules | qt-runtime
	Name     string `json:"name"`
	Version  string `json:"version"`
	License  string `json:"license,omitempty"`
	Homepage string `json:"homepage,omitempty"`
	Optional bool   `json:"optional,omitempty"`
	// BundledWithApp components (Qt runtime) never update on their own;
	// they are listed for transparency and change only with the app.
	BundledWithApp bool             `json:"bundled_with_app,omitempty"`
	DefaultPolicy  UpdatePolicy     `json:"default_policy"`
	Assets         []ComponentAsset `json:"assets,omitempty"`
}

// Manifest is the signed component catalogue for one release.
type Manifest struct {
	SchemaVersion int         `json:"schema_version"`
	GeneratedAt   string      `json:"generated_at"` // RFC3339
	Components    []Component `json:"components"`
	// Signature is base64 Ed25519 over the canonical JSON of this manifest
	// with Signature cleared. Required once PinnedManifestPubKey is set.
	Signature string `json:"signature,omitempty"`
}

const DefaultMaxBytes = 256 << 20 // 256 MiB default cap per component archive

// HardMaxBytes bounds even a manifest-declared MaxBytes: a hostile or
// broken manifest must not be able to raise the download cap without
// limit.
const HardMaxBytes = 1 << 30 // 1 GiB

// ParseManifest decodes and validates a manifest. Validation is strict:
// a malformed or unpinned entry must fail closed, never half-apply.
// With no release public key pinned, an online manifest is refused
// unless explicit developer mode (AllowUnsignedManifestEnv=1) is on.
func ParseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("组件清单解析失败: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if err := m.checkFreshness(manifestNow()); err != nil {
		return nil, err
	}
	if pinnedManifestPubKey == "" {
		if !allowUnsignedManifest() {
			return nil, fmt.Errorf("组件清单发布公钥尚未钉入，拒绝在线清单更新（fail-closed；本地开发可显式设 %s=1）", AllowUnsignedManifestEnv)
		}
		return &m, nil
	}
	if err := m.VerifySignature(pinnedManifestPubKey); err != nil {
		return nil, err
	}
	return &m, nil
}

// Manifest freshness bounds. A signed-but-ancient manifest replayed by
// a mirror would roll components back to old (possibly vulnerable)
// versions, so GeneratedAt is mandatory and bounded on both sides.
// Vars (not consts) so tests can pin the clock; production code never
// reassigns them.
var (
	manifestMaxAge  = 180 * 24 * time.Hour
	manifestMaxSkew = 48 * time.Hour // tolerated future-dating (clock skew)
	manifestNow     = time.Now
)

// checkFreshness enforces the GeneratedAt window. Missing/malformed
// timestamps fail closed, in developer mode too: freshness is not part
// of what the unsigned-manifest exception waives.
func (m *Manifest) checkFreshness(now time.Time) error {
	if m.GeneratedAt == "" {
		return fmt.Errorf("组件清单缺少 generated_at，拒绝（无法判断新鲜度）")
	}
	gen, err := time.Parse(time.RFC3339, m.GeneratedAt)
	if err != nil {
		return fmt.Errorf("组件清单 generated_at 不合法（应为 RFC3339）: %q", m.GeneratedAt)
	}
	if gen.After(now.Add(manifestMaxSkew)) {
		return fmt.Errorf("组件清单 generated_at 在未来（%s），拒绝", m.GeneratedAt)
	}
	if now.Sub(gen) > manifestMaxAge {
		return fmt.Errorf("组件清单已过期（generated_at %s，超过 %s），拒绝回放旧清单", m.GeneratedAt, manifestMaxAge)
	}
	return nil
}

// validComponentID restricts component ids to a single safe path
// segment: the id becomes a directory name under the install root, so
// separators/traversal from a hostile manifest must never reach it.
func validComponentID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i, c := range id {
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
		case i > 0 && (c == '-' || c == '_'):
		default:
			return false
		}
	}
	return true
}

func (m *Manifest) Validate() error {
	if m.SchemaVersion != 1 {
		return fmt.Errorf("组件清单 schema_version=%d 不支持", m.SchemaVersion)
	}
	if len(m.Components) > 64 {
		return fmt.Errorf("组件清单组件过多")
	}
	seen := map[string]bool{}
	for _, c := range m.Components {
		if !validComponentID(c.ID) || c.Version == "" {
			return fmt.Errorf("组件 id/version 不合法: %q", c.ID)
		}
		if seen[c.ID] {
			return fmt.Errorf("组件 id 重复: %s", c.ID)
		}
		seen[c.ID] = true
		if !c.DefaultPolicy.Valid() {
			return fmt.Errorf("组件 %s 更新策略非法: %q", c.ID, c.DefaultPolicy)
		}
		if c.BundledWithApp && len(c.Assets) > 0 {
			return fmt.Errorf("组件 %s 随应用打包，不应有独立下载资产", c.ID)
		}
		for _, a := range c.Assets {
			if err := a.Validate(); err != nil {
				return fmt.Errorf("组件 %s: %w", c.ID, err)
			}
		}
	}
	return nil
}

func (a *ComponentAsset) Validate() error {
	if a.Platform == "" || a.Arch == "" {
		return fmt.Errorf("资产缺少 platform/arch")
	}
	if len(a.URLs) == 0 || len(a.URLs) > 8 {
		return fmt.Errorf("资产 %s/%s 下载地址数量非法", a.Platform, a.Arch)
	}
	for _, u := range a.URLs {
		if err := validateHTTPSURL(u); err != nil {
			return fmt.Errorf("资产地址必须是公网 https: %q", u)
		}
	}
	if !IsSHA256Hex(a.SHA256) {
		return fmt.Errorf("资产 %s/%s sha256 未钉住（拒绝自动安装）", a.Platform, a.Arch)
	}
	if a.Size < 0 || a.MaxBytes < 0 || a.MaxBytes > HardMaxBytes || a.Size > HardMaxBytes {
		return fmt.Errorf("资产大小非法")
	}
	if a.MaxBytes > 0 && a.Size > a.MaxBytes {
		return fmt.Errorf("资产大小超过上限")
	}
	switch a.Archive {
	case "zip", "tar.gz", "tar.xz", "raw":
	default:
		return fmt.Errorf("不支持的归档类型 %q", a.Archive)
	}
	if len(a.Extract) == 0 || len(a.Extract) > 512 {
		return fmt.Errorf("资产 %s/%s 提取清单数量非法", a.Platform, a.Arch)
	}
	dests := map[string]bool{}
	for member, dest := range a.Extract {
		if !validExtractPath(member) || !validExtractPath(dest) {
			return fmt.Errorf("提取路径非法: %q -> %q", member, dest)
		}
		if dests[dest] {
			return fmt.Errorf("提取目标重复: %q", dest)
		}
		dests[dest] = true
	}
	if len(a.ExtraAssets) > 8 {
		return fmt.Errorf("资产 %s/%s 附加归档过多", a.Platform, a.Arch)
	}
	for i := range a.ExtraAssets {
		if err := a.ExtraAssets[i].validate(a.Platform, a.Arch, dests); err != nil {
			return err
		}
	}
	return nil
}

func (e *ComponentExtraAsset) validate(platform, arch string, dests map[string]bool) error {
	if len(e.URLs) == 0 || len(e.URLs) > 8 {
		return fmt.Errorf("附加归档 %s/%s 下载地址数量非法", platform, arch)
	}
	for _, u := range e.URLs {
		if err := validateHTTPSURL(u); err != nil {
			return fmt.Errorf("附加归档地址必须是公网 https: %q", u)
		}
	}
	if !IsSHA256Hex(e.SHA256) {
		return fmt.Errorf("附加归档 %s/%s sha256 未钉住（拒绝自动安装）", platform, arch)
	}
	if e.Size < 0 || e.MaxBytes < 0 || e.MaxBytes > HardMaxBytes || e.Size > HardMaxBytes {
		return fmt.Errorf("附加归档大小非法")
	}
	if e.MaxBytes > 0 && e.Size > e.MaxBytes {
		return fmt.Errorf("附加归档大小超过上限")
	}
	switch e.Archive {
	case "zip", "raw":
	default:
		return fmt.Errorf("不支持的附加归档类型 %q", e.Archive)
	}
	if len(e.Extract) == 0 || len(e.Extract) > 512 {
		return fmt.Errorf("附加归档 %s/%s 提取清单数量非法", platform, arch)
	}
	for member, dest := range e.Extract {
		if !validExtractPath(member) || !validExtractPath(dest) {
			return fmt.Errorf("附加归档提取路径非法: %q -> %q", member, dest)
		}
		if dests[dest] {
			return fmt.Errorf("提取目标重复: %q", dest)
		}
		dests[dest] = true
	}
	return nil
}

// validExtractPath reports whether p is a clean relative slash path:
// no absolute/drive/backslash forms, no "." or ".." segments.
func validExtractPath(p string) bool {
	if p == "" || strings.Contains(p, "\\") || strings.Contains(p, ":") ||
		path.IsAbs(p) || path.Clean(p) != p {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// AssetFor returns the asset matching platform/arch, or nil.
func (c *Component) AssetFor(platform, arch string) *ComponentAsset {
	for i := range c.Assets {
		if c.Assets[i].Platform == platform && c.Assets[i].Arch == arch {
			return &c.Assets[i]
		}
	}
	return nil
}

// Find returns the component with the given id, or nil.
func (m *Manifest) Find(id string) *Component {
	for i := range m.Components {
		if m.Components[i].ID == id {
			return &m.Components[i]
		}
	}
	return nil
}

// CanonicalBytes is the byte string the signature covers.
func (m *Manifest) CanonicalBytes() ([]byte, error) {
	clone := *m
	clone.Signature = ""
	return json.Marshal(clone)
}

// VerifySignature checks the Ed25519 signature against a base64 public key.
func (m *Manifest) VerifySignature(pubKeyB64 string) error {
	pub, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("清单签名公钥非法")
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("组件清单缺少有效签名，拒绝")
	}
	body, err := m.CanonicalBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), body, sig) {
		return fmt.Errorf("组件清单签名校验失败，拒绝")
	}
	return nil
}

// IsSHA256Hex reports whether s is exactly 64 hex characters.
func IsSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
