package cert

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// CertStore is fingerprint-keyed: a fingerprint that is not this CA's
// must be refused before any trust-store command runs.
func TestDirStoreFingerprintKeyed(t *testing.T) {
	dir := t.TempDir()
	store := &DirStore{Dir: dir}
	ca, err := store.EnsureCA()
	if err != nil {
		t.Fatal(err)
	}
	fp, err := store.Fingerprint()
	if err != nil || fp != ThumbprintSHA1(ca.Certificate()) {
		t.Fatalf("fingerprint %q %v", fp, err)
	}
	other := strings.Repeat("AB", 20)
	calls := fakeTrustCmd(t, "windows")
	if err := store.InstallTrust(other); err == nil {
		t.Fatal("install with another CA's fingerprint must be refused")
	}
	if err := store.RemoveTrust(other); err == nil {
		t.Fatal("remove with another CA's fingerprint must be refused")
	}
	if len(*calls) != 0 {
		t.Fatalf("refused operations must not run trust commands: %v", *calls)
	}
	for _, bad := range []string{"", "xyz", strings.Repeat("A", 39), strings.Repeat("A", 41), strings.Repeat("G", 40)} {
		if err := store.RemoveTrust(bad); err == nil {
			t.Errorf("malformed fingerprint %q must be refused", bad)
		}
	}
	// Correct fingerprint (lowercase accepted) reaches certutil.
	if err := store.InstallTrust(strings.ToLower(fp)); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || !strings.Contains(strings.Join((*calls)[0], " "), "-addstore Root") {
		t.Fatalf("install calls %v", *calls)
	}
	// No probe injected: known=false, never a guessed answer.
	present, known, _, err := store.VerifyTrust(fp)
	if err != nil || present || known {
		t.Fatalf("no-probe verify = %v %v %v", present, known, err)
	}
	store.Probe = func(got string) (bool, bool, string) {
		if got != fp {
			t.Errorf("probe fingerprint %q want %q", got, fp)
		}
		return true, true, "present"
	}
	if present, known, _, err := store.VerifyTrust(fp); err != nil || !present || !known {
		t.Fatalf("probe verify = %v %v %v", present, known, err)
	}
}

// Uninstall recovery: CA files already gone, fingerprint recovered
// from the runtime-state snapshot — removal by that fingerprint must
// still work (it is the only identifier left).
func TestDirStoreRemoveTrustAfterFilesGone(t *testing.T) {
	store := &DirStore{Dir: t.TempDir()} // no ca.crt
	fp := strings.Repeat("CD", 20)
	calls := fakeTrustCmd(t, "darwin")
	if err := store.RemoveTrust(fp); err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, c := range *calls {
		joined += strings.Join(c, " ") + "\n"
	}
	if !strings.Contains(joined, "delete-certificate -Z "+fp) {
		t.Fatalf("darwin removal by recovered fingerprint: %v", *calls)
	}
	// But installing trust without the certificate file must fail.
	if err := store.InstallTrust(fp); err == nil {
		t.Fatal("install without ca.crt must fail")
	}
}

// Trust command failures propagate; they are never swallowed as
// "already removed".
func TestRemoveTrustCommandFailurePropagates(t *testing.T) {
	ca, err := EnsureCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	oldCmd, oldOS := runTrustCmd, goos
	runTrustCmd = func(name string, args ...string) ([]byte, error) {
		return []byte("certutil: object not found"), errors.New("exit status 1")
	}
	goos = "windows"
	t.Cleanup(func() { runTrustCmd, goos = oldCmd, oldOS })
	if err := ca.RemoveTrust(); err == nil {
		t.Fatal("certutil failure must propagate")
	}
	if err := ca.InstallTrust(); err == nil {
		t.Fatal("certutil install failure must propagate")
	}
	// Nil / unloaded CA install is an error, not a panic or no-op.
	var nilCA *CA
	if err := nilCA.InstallTrust(); err == nil {
		t.Fatal("nil CA InstallTrust must error")
	}
	if err := (&CA{dir: t.TempDir()}).InstallTrust(); err == nil {
		t.Fatal("missing ca.crt InstallTrust must error")
	}
}

// FingerprintOfCertFile accepts DER as well as PEM and rejects a PEM
// block that is not a certificate.
func TestFingerprintOfCertFileForms(t *testing.T) {
	dir := t.TempDir()
	ca, err := EnsureCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	der := filepath.Join(dir, "ca.der")
	if err := os.WriteFile(der, ca.Certificate().Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	fp, err := FingerprintOfCertFile(der)
	if err != nil || fp != ThumbprintSHA1(ca.Certificate()) {
		t.Fatalf("DER fingerprint %q %v", fp, err)
	}
	notCert := filepath.Join(dir, "key.pem")
	keyPEM, _ := os.ReadFile(ca.KeyPath())
	os.WriteFile(notCert, keyPEM, 0o600)
	if _, err := FingerprintOfCertFile(notCert); err == nil {
		t.Fatal("private-key PEM must not yield a fingerprint")
	}
	if ThumbprintSHA1(nil) != "" {
		t.Fatal("nil cert thumbprint must be empty")
	}
}

// The icacls plan is a pure function: exact sequence, argv form (no
// shell), and hostile account names refused.
func TestIcaclsPlan(t *testing.T) {
	plan, err := icaclsPlan(`C:\Users\x\AppData\Local\WCD\ca\ca.key`, `DESKTOP-1\chou`)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"icacls", `C:\Users\x\AppData\Local\WCD\ca\ca.key`, "/reset"},
		{"icacls", `C:\Users\x\AppData\Local\WCD\ca\ca.key`, "/grant:r", `DESKTOP-1\chou:(F)`},
		{"icacls", `C:\Users\x\AppData\Local\WCD\ca\ca.key`, "/grant:r", "SYSTEM:(F)"},
		{"icacls", `C:\Users\x\AppData\Local\WCD\ca\ca.key`, "/inheritance:r"},
	}
	if len(plan) != len(want) {
		t.Fatalf("plan %v", plan)
	}
	for i := range want {
		if strings.Join(plan[i], "\x00") != strings.Join(want[i], "\x00") {
			t.Errorf("plan[%d]=%v want %v", i, plan[i], want[i])
		}
	}
	for _, bad := range []string{"", "-x", "/grant", "*S-1-5-18", "evil:(F)", `a\b\c`, "a\nb", `a"b`, strings.Repeat("a", 300)} {
		if _, err := icaclsPlan("ca.key", bad); err == nil {
			t.Errorf("account %q must be refused", bad)
		}
	}
	if _, err := icaclsPlan("", "chou"); err == nil {
		t.Error("empty key path must be refused")
	}
}

// EnsureCA leaves the private key at 0600 on Unix, including when a
// pre-existing key had looser permissions.
func TestEnsureCAKeyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits do not express Windows ACLs; icacls plan covered above")
	}
	dir := t.TempDir()
	ca, err := EnsureCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(ca.KeyPath()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %o want 600", fi.Mode().Perm())
	}
	os.Chmod(ca.KeyPath(), 0o644)
	if _, err := EnsureCA(dir); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(ca.KeyPath()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("reloaded key mode %o want 600 (must be re-tightened)", fi.Mode().Perm())
	}
}
