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
// maintainer, private half never in the repo), network manifests are only
// accepted over HTTPS from the authoritative host list and executable
// components default to "notify" (user confirms) rather than silent auto
// install. See packaging/COMPONENTS.md.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// PinnedManifestPubKey is the base64 Ed25519 public key that must sign
// component manifests. Empty = signing key not yet generated; see above.
const PinnedManifestPubKey = ""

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

const DefaultMaxBytes = 256 << 20 // 256 MiB hard cap per component archive

// ParseManifest decodes and validates a manifest. Validation is strict:
// a malformed or unpinned entry must fail closed, never half-apply.
func ParseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("组件清单解析失败: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if PinnedManifestPubKey != "" {
		if err := m.VerifySignature(PinnedManifestPubKey); err != nil {
			return nil, err
		}
	}
	return &m, nil
}

func (m *Manifest) Validate() error {
	if m.SchemaVersion != 1 {
		return fmt.Errorf("组件清单 schema_version=%d 不支持", m.SchemaVersion)
	}
	seen := map[string]bool{}
	for _, c := range m.Components {
		if c.ID == "" || c.Version == "" {
			return fmt.Errorf("组件缺少 id/version")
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
	if len(a.URLs) == 0 {
		return fmt.Errorf("资产 %s/%s 无下载地址", a.Platform, a.Arch)
	}
	for _, u := range a.URLs {
		parsed, err := url.Parse(u)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return fmt.Errorf("资产地址必须是 https: %q", u)
		}
	}
	if !IsSHA256Hex(a.SHA256) {
		return fmt.Errorf("资产 %s/%s sha256 未钉住（拒绝自动安装）", a.Platform, a.Arch)
	}
	if a.Size < 0 || a.MaxBytes < 0 {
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
	if len(a.Extract) == 0 {
		return fmt.Errorf("资产 %s/%s 无提取清单", a.Platform, a.Arch)
	}
	for member, dest := range a.Extract {
		if member == "" || dest == "" || strings.Contains(dest, "..") ||
			strings.HasPrefix(dest, "/") || strings.Contains(dest, "\\") {
			return fmt.Errorf("提取路径非法: %q -> %q", member, dest)
		}
	}
	return nil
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
