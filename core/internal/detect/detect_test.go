package detect

import (
	"os"
	"path/filepath"
	"testing"

	"wcd/internal/cert"
	"wcd/internal/ffmpeg"
)

func TestPlistString(t *testing.T) {
	plist := `<plist><dict><key>CFBundleShortVersionString</key><string>4.1.2</string></dict></plist>`
	if got := plistString(plist, "CFBundleShortVersionString"); got != "4.1.2" {
		t.Fatalf("got %q", got)
	}
	if got := plistString(plist, "Missing"); got != "" {
		t.Fatalf("missing key got %q", got)
	}
}

func TestRunCAExistsVersusTrusted(t *testing.T) {
	dir := t.TempDir()
	// No CA: exists=false, trusted known=false.
	rep := Run(filepath.Join(dir, "ca"), &ffmpeg.Tool{})
	if rep.CAExists {
		t.Fatal("ca_exists should be false without files")
	}
	if rep.CertTrusted == nil || *rep.CertTrusted || !rep.CertTrustKnown {
		t.Fatalf("no CA must be known-untrusted: %+v", rep)
	}
	if rep.RenderPath == "" {
		t.Fatal("render_path must always be set")
	}
	// CA generated but not installed: exists=true; on Linux trust is unknown
	// (nil), never silently true.
	caDir := filepath.Join(dir, "ca2")
	if _, err := cert.EnsureCA(caDir); err != nil {
		t.Fatal(err)
	}
	rep = Run(caDir, &ffmpeg.Tool{})
	if !rep.CAExists || rep.CAExpired || rep.CAExpiresAt == nil {
		t.Fatalf("generated CA state wrong: %+v", rep)
	}
	if rep.CertTrusted != nil && *rep.CertTrusted {
		// Only acceptable if the OS store really has it (win/mac dev box);
		// the check description must say how it was determined.
		if rep.CertTrustCheck == "" {
			t.Fatal("trusted=true without check description")
		}
	}
	_ = os.Getenv
}
