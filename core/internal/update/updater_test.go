package update

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func freshManifest() Manifest {
	return Manifest{
		SchemaVersion: 1,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Components: []Component{{
			ID: "ffmpeg", Version: "9.1", DefaultPolicy: PolicyNotify,
			Assets: []ComponentAsset{{
				Platform: "linux", Arch: "amd64",
				URLs:    []string{"https://example.com/f.zip"},
				SHA256:  strings.Repeat("a", 64),
				Archive: "zip",
				Extract: map[string]string{"ffmpeg": "ffmpeg"},
			}},
		}},
	}
}

// VerifySignature negatives: empty/malformed/wrong public key, empty
// or truncated signature — all fail closed.
func TestVerifySignatureNegatives(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	m := freshManifest()
	body, _ := m.CanonicalBytes()
	sig := ed25519.Sign(priv, body)
	m.Signature = base64.StdEncoding.EncodeToString(sig)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := m.VerifySignature(pubB64); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	for name, key := range map[string]string{
		"empty-key":   "",
		"bad-b64-key": "!!!not-base64!!!",
		"short-key":   base64.StdEncoding.EncodeToString(pub[:16]),
		"wrong-key":   base64.StdEncoding.EncodeToString(otherPub),
	} {
		if err := m.VerifySignature(key); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	for name, s := range map[string]string{
		"empty-sig":    "",
		"bad-b64-sig":  "@@@",
		"short-sig":    base64.StdEncoding.EncodeToString(sig[:32]),
		"zero-sig":     base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
		"flipped-byte": base64.StdEncoding.EncodeToString(append([]byte{sig[0] ^ 1}, sig[1:]...)),
	} {
		bad := m
		bad.Signature = s
		if err := bad.VerifySignature(pubB64); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

// Freshness: missing/malformed/expired/future generated_at are refused
// even in developer mode and even with a valid signature (replay of an
// old signed manifest must not roll components back).
func TestManifestFreshness(t *testing.T) {
	now := time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
	oldNow := manifestNow
	manifestNow = func() time.Time { return now }
	defer func() { manifestNow = oldNow }()
	t.Setenv(AllowUnsignedManifestEnv, "1") // dev mode must not waive freshness

	cases := map[string]string{
		"missing":   "",
		"malformed": "yesterday",
		"expired":   now.Add(-manifestMaxAge - time.Hour).Format(time.RFC3339),
		"future":    now.Add(manifestMaxSkew + time.Hour).Format(time.RFC3339),
	}
	for name, gen := range cases {
		m := freshManifest()
		m.GeneratedAt = gen
		data, _ := json.Marshal(m)
		if _, err := ParseManifest(data); err == nil {
			t.Errorf("%s generated_at %q must be refused", name, gen)
		}
	}
	for name, gen := range map[string]string{
		"now":       now.Format(time.RFC3339),
		"edge-old":  now.Add(-manifestMaxAge + time.Hour).Format(time.RFC3339),
		"edge-skew": now.Add(manifestMaxSkew - time.Hour).Format(time.RFC3339),
		"with-zone": now.In(time.FixedZone("CST", 8*3600)).Format(time.RFC3339),
	} {
		m := freshManifest()
		m.GeneratedAt = gen
		data, _ := json.Marshal(m)
		if _, err := ParseManifest(data); err != nil {
			t.Errorf("%s generated_at %q must pass: %v", name, gen, err)
		}
	}
}

// Pipeline stage order: an unverified manifest never reaches Install;
// the asset installed is the one from the verified manifest.
func TestPipelineUpdateStageOrder(t *testing.T) {
	t.Setenv(AllowUnsignedManifestEnv, "1")
	installCalls := 0
	var installedAsset *ComponentAsset
	p := Pipeline{InstallFn: func(ctx context.Context, comp *Component, asset *ComponentAsset, root string) (*InstallResult, error) {
		installCalls++
		installedAsset = asset
		return &InstallResult{ComponentID: comp.ID, Version: comp.Version, Dir: root}, nil
	}}
	src := func(m Manifest) ManifestSource {
		return func(ctx context.Context) ([]byte, error) { return json.Marshal(m) }
	}
	res, err := p.Update(context.Background(), src(freshManifest()), "ffmpeg", "linux", "amd64", "/root")
	if err != nil || res.Version != "9.1" || installCalls != 1 {
		t.Fatalf("update %+v calls=%d err=%v", res, installCalls, err)
	}
	if installedAsset == nil || installedAsset.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("installed asset must come from the manifest: %+v", installedAsset)
	}

	// Expired manifest: refused before Install.
	expired := freshManifest()
	expired.GeneratedAt = time.Now().Add(-manifestMaxAge - time.Hour).UTC().Format(time.RFC3339)
	if _, err := p.Update(context.Background(), src(expired), "ffmpeg", "linux", "amd64", "/root"); err == nil {
		t.Fatal("expired manifest must be refused")
	}
	// Unknown component / wrong platform: refused before Install.
	if _, err := p.Update(context.Background(), src(freshManifest()), "nope", "linux", "amd64", "/root"); err == nil {
		t.Fatal("unknown component must be refused")
	}
	if _, err := p.Update(context.Background(), src(freshManifest()), "ffmpeg", "windows", "amd64", "/root"); err == nil {
		t.Fatal("missing platform asset must be refused")
	}
	// Source failure and nil source.
	boom := func(ctx context.Context) ([]byte, error) { return nil, errors.New("net boom") }
	if _, err := p.Update(context.Background(), boom, "ffmpeg", "linux", "amd64", "/root"); err == nil {
		t.Fatal("source failure must propagate")
	}
	if _, err := p.FetchManifest(context.Background(), nil); err == nil {
		t.Fatal("nil source must be refused")
	}
	if installCalls != 1 {
		t.Fatalf("Install must run exactly once (happy path), ran %d", installCalls)
	}
}

// Extraction negatives beyond the byte/entry caps in update_test.go:
// symlink members, duplicate members, missing members, traversal
// destinations, raw oversize, setuid stripping.
func TestExtractNegatives(t *testing.T) {
	writeZip := func(build func(zw *zip.Writer)) string {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		build(zw)
		zw.Close()
		p := filepath.Join(t.TempDir(), "a.zip")
		if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Symlink member named in the allowlist is still refused.
	arc := writeZip(func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "ffmpeg"}
		hdr.SetMode(os.ModeSymlink | 0o777)
		w, _ := zw.CreateHeader(hdr)
		w.Write([]byte("/etc/passwd"))
	})
	if _, err := extractZipAllowlist(arc, t.TempDir(), map[string]string{"ffmpeg": "ffmpeg"}); err == nil {
		t.Fatal("symlink member must be refused")
	}
	// Duplicate member.
	arc = writeZip(func(zw *zip.Writer) {
		for i := 0; i < 2; i++ {
			w, _ := zw.Create("ffmpeg")
			w.Write([]byte("x"))
		}
	})
	if _, err := extractZipAllowlist(arc, t.TempDir(), map[string]string{"ffmpeg": "ffmpeg"}); err == nil {
		t.Fatal("duplicate member must be refused")
	}
	// Missing required member.
	arc = writeZip(func(zw *zip.Writer) {
		w, _ := zw.Create("other")
		w.Write([]byte("x"))
	})
	if _, err := extractZipAllowlist(arc, t.TempDir(), map[string]string{"ffmpeg": "ffmpeg"}); err == nil {
		t.Fatal("missing member must be refused")
	}
	// Traversal destination in the extract map.
	arc = writeZip(func(zw *zip.Writer) {
		w, _ := zw.Create("ffmpeg")
		w.Write([]byte("x"))
	})
	stage := t.TempDir()
	if _, err := extractZipAllowlist(arc, stage, map[string]string{"ffmpeg": "../evil"}); err == nil {
		t.Fatal("traversal destination must be refused")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(stage), "evil")); !os.IsNotExist(err) {
		t.Fatal("nothing may be written outside the stage dir")
	}
	// Not a zip at all.
	notZip := filepath.Join(t.TempDir(), "a.zip")
	os.WriteFile(notZip, []byte("definitely not a zip"), 0o644)
	if _, err := extractZipAllowlist(notZip, t.TempDir(), map[string]string{"ffmpeg": "ffmpeg"}); err == nil {
		t.Fatal("non-zip archive must be refused")
	}
	// Raw asset over the per-file cap, and raw with a multi-file map.
	oldFile := maxExtractFileBytes
	maxExtractFileBytes = 4
	defer func() { maxExtractFileBytes = oldFile }()
	raw := filepath.Join(t.TempDir(), "raw.bin")
	os.WriteFile(raw, []byte("12345"), 0o644)
	rawStage := t.TempDir()
	if _, err := installRaw(raw, rawStage, map[string]string{"raw": "ffmpeg"}); err == nil {
		t.Fatal("raw oversize must be refused")
	}
	if _, err := os.Stat(filepath.Join(rawStage, "ffmpeg")); !os.IsNotExist(err) {
		t.Fatal("oversize raw file must be cleaned up")
	}
	if _, err := installRaw(raw, t.TempDir(), map[string]string{"a": "a", "b": "b"}); err == nil {
		t.Fatal("raw asset with two destinations must be refused")
	}
	// Setuid/setgid/sticky bits from the archive are never honoured.
	if perm := extractPerm("tool", os.ModeSetuid|os.ModeSetgid|os.ModeSticky|0o777); perm != 0o755 {
		t.Fatalf("extractPerm with special bits = %o want 755", perm)
	}
	if perm := extractPerm("LICENSE", 0o777); perm != 0o644 {
		t.Fatalf("doc perm = %o want 644", perm)
	}
}
