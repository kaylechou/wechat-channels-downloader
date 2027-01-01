package detect

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// fakeTrustStore feeds canned command output; it proves query arguments
// and parsing only, not real Windows/macOS trust-store behaviour.
func fakeTrustStore(t *testing.T, fakeOS string, handler func(name string, args []string) ([]byte, error)) *[][]string {
	t.Helper()
	oldCmd, oldOS := runCmd, goos
	var calls [][]string
	runCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		return handler(name, args)
	}
	goos = fakeOS
	t.Cleanup(func() { runCmd, goos = oldCmd, oldOS })
	return &calls
}

func TestCheckTrustWindowsByFingerprint(t *testing.T) {
	caDir := t.TempDir()
	ca, err := cert.EnsureCA(caDir)
	if err != nil {
		t.Fatal(err)
	}
	tp := cert.ThumbprintSHA1(ca.Certificate())
	calls := fakeTrustStore(t, "windows", func(string, []string) ([]byte, error) {
		return []byte("ok"), nil
	})
	trusted, _ := checkTrust(caDir)
	if trusted == nil || !*trusted {
		t.Fatalf("windows present-by-thumbprint must be trusted: %v", trusted)
	}
	joined := strings.Join((*calls)[0], " ")
	if !strings.Contains(joined, tp) || strings.Contains(joined, CACommonName) {
		t.Fatalf("query must be by fingerprint, not CN: %s", joined)
	}
	fakeTrustStore(t, "windows", func(string, []string) ([]byte, error) {
		return nil, errors.New("not found")
	})
	trusted, _ = checkTrust(caDir)
	if trusted == nil || *trusted {
		t.Fatalf("windows absent must be known-untrusted: %v", trusted)
	}
	// No local ca.crt: fingerprint unknown -> unknown, never guessed.
	trusted, _ = checkTrust(t.TempDir())
	if trusted != nil {
		t.Fatalf("missing ca.crt must be unknown: %v", *trusted)
	}
}

func TestCheckTrustDarwinPresenceIsNotTrust(t *testing.T) {
	caDir := t.TempDir()
	ca, err := cert.EnsureCA(caDir)
	if err != nil {
		t.Fatal(err)
	}
	tp := cert.ThumbprintSHA1(ca.Certificate())
	findOut := "SHA-256 hash: AAAA\nSHA-1 hash: " + tp + "\n"
	trustDump := "Number of trust settings : 1\nCert 0: " + CACommonName + "\n" +
		"   Number of trust settings : 1\n   Trust Setting 0:\n" +
		"      Result Type : kSecTrustResultTrustRoot\n"
	mk := func(find, dump string, dumpErr error) {
		fakeTrustStore(t, "darwin", func(name string, args []string) ([]byte, error) {
			if len(args) > 0 && args[0] == "dump-trust-settings" {
				return []byte(dump), dumpErr
			}
			return []byte(find), nil
		})
	}
	mk(findOut, trustDump, nil)
	if trusted, _ := checkTrust(caDir); trusted == nil || !*trusted {
		t.Fatalf("present + trustRoot must be trusted: %v", trusted)
	}
	// Present in keychain but no trust setting: NOT trusted.
	mk(findOut, "Number of trust settings : 0\n", nil)
	if trusted, _ := checkTrust(caDir); trusted == nil || *trusted {
		t.Fatalf("keychain presence alone must not be trusted: %v", trusted)
	}
	// Fingerprint absent: known-untrusted even if another CA is trusted.
	mk("SHA-1 hash: "+strings.Repeat("0", 40)+"\n", trustDump, nil)
	if trusted, _ := checkTrust(caDir); trusted == nil || *trusted {
		t.Fatalf("different fingerprint must be untrusted: %v", trusted)
	}
	// Ambiguous (two same-CN trust entries) or dump failure: unknown.
	mk(findOut, trustDump+strings.Replace(trustDump, "Cert 0:", "Cert 1:", 1), nil)
	if trusted, _ := checkTrust(caDir); trusted != nil {
		t.Fatalf("ambiguous trust entries must be unknown: %v", *trusted)
	}
	mk(findOut, "", errors.New("boom"))
	if trusted, _ := checkTrust(caDir); trusted != nil {
		t.Fatalf("dump failure must be unknown: %v", *trusted)
	}
}

func TestParseTrustSettings(t *testing.T) {
	deny := "Cert 0: " + CACommonName + "\n      Result Type : kSecTrustResultDeny\n"
	if found, trusted, amb := parseTrustSettings(deny, CACommonName); !found || trusted || amb {
		t.Fatalf("deny: %v %v %v", found, trusted, amb)
	}
	other := "Cert 0: Some Other CA\n      Result Type : kSecTrustResultTrustRoot\n"
	if found, _, _ := parseTrustSettings(other, CACommonName); found {
		t.Fatal("other CA entry must not count")
	}
}

func TestRunReportsNameConstrained(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")
	if _, err := cert.EnsureCA(caDir); err != nil {
		t.Fatal(err)
	}
	rep := Run(caDir, &ffmpeg.Tool{})
	if rep.CANameConstrained == nil || !*rep.CANameConstrained || rep.CAWarning != "" {
		t.Fatalf("new CA must report constrained, no warning: %+v", rep)
	}
}
