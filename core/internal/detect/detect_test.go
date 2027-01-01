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

// fakeDetectWindows fakes goos/runCmd/fileExists for detectWeChat. Canned
// command output proves orchestration and parsing only, never real
// Windows PowerShell/registry behaviour.
func fakeDetectWindows(t *testing.T, handler func(name string, args []string) ([]byte, error), exists func(string) bool) *[][]string {
	t.Helper()
	oldCmd, oldOS, oldExists := runCmd, goos, fileExists
	var calls [][]string
	runCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		return handler(name, args)
	}
	goos = "windows"
	fileExists = exists
	t.Setenv("ProgramFiles", `C:\Program Files`)
	t.Setenv("ProgramW6432", "")
	t.Setenv("ProgramFiles(x86)", "")
	t.Setenv("LOCALAPPDATA", "")
	t.Cleanup(func() { runCmd, goos, fileExists = oldCmd, oldOS, oldExists })
	return &calls
}

func TestParseProcessPaths(t *testing.T) {
	paths, running := parseProcessPaths("Weixin|D:\\Apps\\Tencent\\Weixin\\Weixin.exe\r\nWeChat|D:\\Apps\\Tencent\\WeChat\\WeChat.exe\r\n")
	if !running || len(paths) != 2 || paths[0] != `D:\Apps\Tencent\Weixin\Weixin.exe` {
		t.Fatalf("custom install paths: running=%v paths=%v", running, paths)
	}
	// Path hidden (access denied): still running, no path.
	paths, running = parseProcessPaths("Weixin|\r\n")
	if !running || len(paths) != 0 {
		t.Fatalf("hidden path must still be running: %v %v", running, paths)
	}
	// No process / unrelated lines: not running.
	if _, running = parseProcessPaths(""); running {
		t.Fatal("empty output must not be running")
	}
	if _, running = parseProcessPaths("explorer|C:\\Windows\\explorer.exe\n"); running {
		t.Fatal("unrelated process must not count as WeChat running")
	}
}

func TestParseRegValuesAndRegistryCandidates(t *testing.T) {
	appPaths := "\r\nHKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\Weixin.exe\r\n" +
		"    (Default)    REG_SZ    D:\\My Apps\\Tencent\\Weixin\\Weixin.exe\r\n" +
		"    Path    REG_SZ    D:\\My Apps\\Tencent\\Weixin\\\r\n"
	vals := parseRegValues(appPaths)
	if len(vals) != 2 || vals[0].Name != "(Default)" || vals[0].Value != `D:\My Apps\Tencent\Weixin\Weixin.exe` {
		t.Fatalf("reg values parsed wrong: %+v", vals)
	}
	cands := registryCandidates(appPaths)
	if len(cands) == 0 || cands[0] != `D:\My Apps\Tencent\Weixin\Weixin.exe` {
		t.Fatalf("App Paths candidate wrong: %v", cands)
	}

	uninstall := "HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WeChat\r\n" +
		"    DisplayName    REG_SZ    微信\r\n" +
		"    DisplayIcon    REG_SZ    D:\\WeChatApps\\Weixin\\Weixin.exe,0\r\n" +
		"    InstallLocation    REG_SZ    D:\\WeChatApps\\Weixin\r\n" +
		"    UninstallString    REG_SZ    \"D:\\WeChatApps\\Weixin\\Uninstall.exe\"\r\n"
	cands = registryCandidates(uninstall)
	if len(cands) == 0 || cands[0] != `D:\WeChatApps\Weixin\Weixin.exe` {
		t.Fatalf("DisplayIcon candidate wrong (icon index must be stripped): %v", cands)
	}

	// REG_EXPAND_SZ values are environment-expanded.
	t.Setenv("ProgramFiles", `C:\Program Files`)
	expand := "    InstallPath    REG_EXPAND_SZ    %ProgramFiles%\\Tencent\\WeChat\r\n"
	cands = registryCandidates(expand)
	found := false
	for _, c := range cands {
		if c == `C:\Program Files\Tencent\WeChat\WeChat.exe` {
			found = true
		}
	}
	if !found {
		t.Fatalf("expanded InstallPath candidate missing: %v", cands)
	}
	// Non-path values never become candidates.
	if cands := registryCandidates("    Version    REG_SZ    4.1.2\r\n"); len(cands) != 0 {
		t.Fatalf("non-path registry value became candidate: %v", cands)
	}
}

func TestExpandWindowsCandidate(t *testing.T) {
	if got := expandWindowsCandidate(`D:\Apps\Weixin\Weixin.exe`); len(got) != 1 || got[0] != `D:\Apps\Weixin\Weixin.exe` {
		t.Fatalf("exe itself: %v", got)
	}
	got := expandWindowsCandidate(`"D:\Apps\Weixin\Uninstall.exe" /S`)
	if len(got) == 0 || got[0] != `D:\Apps\Weixin\Weixin.exe` {
		t.Fatalf("uninstaller dir: %v", got)
	}
	got = expandWindowsCandidate(`D:\Apps\Tencent`)
	joined := strings.Join(got, ";")
	if !strings.Contains(joined, `D:\Apps\Tencent\Weixin\Weixin.exe`) ||
		!strings.Contains(joined, `D:\Apps\Tencent\WeChat\WeChat.exe`) {
		t.Fatalf("Tencent parent dir variants missing: %v", got)
	}
	if got := expandWindowsCandidate("not a path"); got != nil {
		t.Fatalf("junk must yield nil: %v", got)
	}
}

func TestDetectWeChatCustomInstallRunning(t *testing.T) {
	// The real-machine case: WeChat running from D:, nothing under
	// ProgramFiles. The process path alone must prove found+running,
	// without registry/tasklist probing.
	calls := fakeDetectWindows(t, func(name string, args []string) ([]byte, error) {
		if name == "powershell" {
			return []byte("Weixin|D:\\Apps\\Tencent\\Weixin\\Weixin.exe\r\n"), nil
		}
		return nil, errors.New("must not be called: " + name)
	}, func(string) bool { return false })
	found, path, running := detectWeChat()
	if !found || !running || path != `D:\Apps\Tencent\Weixin\Weixin.exe` {
		t.Fatalf("custom running install: found=%v path=%q running=%v", found, path, running)
	}
	if len(*calls) != 1 {
		t.Fatalf("process path hit must short-circuit probing: %v", *calls)
	}
}

func TestDetectWeChatRunningPathHiddenRegistryFinds(t *testing.T) {
	custom := `D:\Apps\Tencent\Weixin\Weixin.exe`
	fakeDetectWindows(t, func(name string, args []string) ([]byte, error) {
		switch name {
		case "powershell":
			return []byte("Weixin|\r\n"), nil // running, path hidden
		case "reg":
			if strings.Contains(args[1], `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Weixin.exe`) {
				return []byte("    (Default)    REG_SZ    " + custom + "\r\n"), nil
			}
		}
		return nil, errors.New("not present")
	}, func(p string) bool { return p == custom })
	found, path, running := detectWeChat()
	if !found || !running || path != custom {
		t.Fatalf("registry fallback: found=%v path=%q running=%v", found, path, running)
	}
}

func TestDetectWeChatRunningIndependentOfFound(t *testing.T) {
	// Running (tasklist) but install nowhere findable: running must
	// still be true even though found is false.
	fakeDetectWindows(t, func(name string, args []string) ([]byte, error) {
		switch name {
		case "powershell":
			return nil, errors.New("powershell blocked")
		case "tasklist":
			return []byte("Weixin.exe                   1234 Console\r\n"), nil
		}
		return nil, errors.New("not present")
	}, func(string) bool { return false })
	found, path, running := detectWeChat()
	if found || path != "" || !running {
		t.Fatalf("running must be independent of found: found=%v path=%q running=%v", found, path, running)
	}
}

func TestDetectWeChatRegistryWOWUninstallNotRunning(t *testing.T) {
	custom := `D:\WeChatApps\Weixin\Weixin.exe`
	calls := fakeDetectWindows(t, func(name string, args []string) ([]byte, error) {
		switch name {
		case "powershell", "tasklist":
			return []byte(""), nil
		case "reg":
			if strings.Contains(args[1], `WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\WeChat`) {
				return []byte("    InstallLocation    REG_SZ    D:\\WeChatApps\\Weixin\r\n"), nil
			}
		}
		return nil, errors.New("not present")
	}, func(p string) bool { return p == custom })
	found, path, running := detectWeChat()
	if !found || running || path != custom {
		t.Fatalf("WOW6432Node uninstall fallback: found=%v path=%q running=%v", found, path, running)
	}
	queriedWOW := false
	for _, c := range *calls {
		if len(c) > 2 && strings.Contains(c[2], "WOW6432Node") {
			queriedWOW = true
		}
	}
	if !queriedWOW {
		t.Fatalf("WOW6432Node keys must be queried: %v", *calls)
	}
}

func TestWechatRegistryKeysCoverHives(t *testing.T) {
	joined := strings.Join(wechatRegistryKeys(), "\n")
	for _, want := range []string{
		`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Weixin.exe`,
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\WeChat.exe`,
		`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\Weixin.exe`,
		`HKCU\SOFTWARE\Tencent\Weixin`,
		`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\WeChat`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("registry keys missing %q", want)
		}
	}
}
