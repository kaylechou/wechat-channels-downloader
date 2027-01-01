package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// SysProxyManager adapter over the transactional implementation:
// snapshot/apply/verify/restore through the interface only.
func TestOSSysProxyManagerFlow(t *testing.T) {
	f := installFakeOS(t, testOriginal)
	backup := filepath.Join(t.TempDir(), "sysproxy-backup.json")
	var mgr SysProxyManager = &OSSysProxyManager{BackupPath: backup}

	snap, err := mgr.Snapshot()
	if err != nil || snap.Server != testOriginal.Server {
		t.Fatalf("snapshot %+v %v", snap, err)
	}
	original, err := mgr.Apply("127.0.0.1:18080", "")
	if err != nil {
		t.Fatal(err)
	}
	if original.Server != testOriginal.Server || f.current.Server != "127.0.0.1:18080" {
		t.Fatalf("apply: original %+v current %+v", original, f.current)
	}
	// Verify against the original must fail while our proxy is live.
	if err := mgr.Verify(original); err == nil {
		t.Fatal("verify must fail while OS still points at our proxy")
	}
	if err := mgr.Restore(nil); err != nil {
		t.Fatal(err)
	}
	if f.current != testOriginal {
		t.Fatalf("restored current %+v want %+v", f.current, testOriginal)
	}
	if err := mgr.Verify(original); err != nil {
		t.Fatalf("verify after restore: %v", err)
	}
	// Idempotent second restore (nothing left) is success.
	if err := mgr.Restore(nil); err != nil {
		t.Fatalf("idempotent restore: %v", err)
	}
}

// A custom bypass list is refused explicitly, never silently dropped;
// non-loopback apply targets are refused before any OS mutation.
func TestOSSysProxyManagerRefusals(t *testing.T) {
	f := installFakeOS(t, testOriginal)
	mgr := &OSSysProxyManager{BackupPath: filepath.Join(t.TempDir(), "b.json")}
	if _, err := mgr.Apply("127.0.0.1:18080", "*.example.com"); err == nil {
		t.Fatal("custom bypass must be refused, not ignored")
	}
	if _, err := mgr.Apply("8.8.8.8:8080", ""); err == nil {
		t.Fatal("non-loopback proxy target must be refused")
	}
	if f.current != testOriginal {
		t.Fatalf("refused applies mutated OS state: %+v", f.current)
	}
	if _, err := (&OSSysProxyManager{}).Apply("127.0.0.1:18080", ""); err == nil {
		t.Fatal("empty backup path must be refused")
	}
	if err := (&OSSysProxyManager{}).Restore(nil); err == nil {
		t.Fatal("empty backup path restore must be refused")
	}
	if err := mgr.Verify(nil); err == nil {
		t.Fatal("verify with no snapshot must error")
	}
}

// Snapshot failure (OS read error) aborts Apply before anything is
// written: no backup, no transaction residue, OS untouched. This is
// the interface-level view of the snapshot-failure recovery case; the
// state-machine internals are covered by runtime_state_test.go.
func TestOSSysProxyManagerSnapshotFailure(t *testing.T) {
	f := installFakeOS(t, testOriginal)
	oldRead := readSystemProxyFn
	readSystemProxyFn = func() (*SysProxyState, error) {
		return nil, errors.New("reg query boom")
	}
	t.Cleanup(func() { readSystemProxyFn = oldRead })

	dir := t.TempDir()
	backup := filepath.Join(dir, "sysproxy-backup.json")
	mgr := &OSSysProxyManager{BackupPath: backup}
	if _, err := mgr.Snapshot(); err == nil {
		t.Fatal("snapshot must surface the OS read error")
	}
	if _, err := mgr.Apply("127.0.0.1:18080", ""); err == nil {
		t.Fatal("apply must abort when the snapshot fails")
	}
	if f.current != testOriginal {
		t.Fatalf("OS mutated despite snapshot failure: %+v", f.current)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatal("no backup may be written when the snapshot fails")
	}
	if _, residue, err := Residue(backup); err != nil || residue {
		t.Fatalf("no transaction residue expected: residue=%v err=%v", residue, err)
	}
}

// Restore(snapshot) direct path: restores exactly the given state and
// verifies; a restore that does not take effect is an error.
func TestOSSysProxyManagerRestoreSnapshotDirect(t *testing.T) {
	f := installFakeOS(t, SysProxyState{Version: 2, Enabled: true, Server: "127.0.0.1:18080",
		Override: "<local>", HasEnable: true, HasServer: true, HasOverride: true})
	mgr := &OSSysProxyManager{BackupPath: filepath.Join(t.TempDir(), "b.json")}
	if err := mgr.Restore(&testOriginal); err != nil {
		t.Fatal(err)
	}
	if f.current != testOriginal {
		t.Fatalf("current %+v want %+v", f.current, testOriginal)
	}
	f.lieOnVerify = true
	f.current = SysProxyState{Version: 2, Enabled: true, Server: "127.0.0.1:18080",
		Override: "<local>", HasEnable: true, HasServer: true, HasOverride: true}
	if err := mgr.Restore(&testOriginal); err == nil {
		t.Fatal("restore that does not take effect must fail verification")
	}
}

// Unsupported OS: Snapshot refuses instead of returning a fake
// "no proxy" state.
func TestOSSysProxyManagerUnsupportedOS(t *testing.T) {
	oldGOOS := sysProxyGOOS
	sysProxyGOOS = func() string { return "linux" }
	t.Cleanup(func() { sysProxyGOOS = oldGOOS })
	mgr := &OSSysProxyManager{BackupPath: filepath.Join(t.TempDir(), "b.json")}
	if _, err := mgr.Snapshot(); err == nil {
		t.Fatal("snapshot on unsupported OS must refuse")
	}
}

// --- parser negatives beyond sysproxy_test.go ---

func TestParseRegQueryNegatives(t *testing.T) {
	// Tab-separated columns and REG_EXPAND_SZ are accepted; values
	// keep inner spaces.
	st, err := parseRegQuery("    ProxyEnable\tREG_DWORD\t0x2\r\n" +
		"    ProxyServer    REG_EXPAND_SZ    %PROXY_HOST%:8080\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Enabled || st.Server != "%PROXY_HOST%:8080" {
		t.Fatalf("tab/expand parse: %+v", st)
	}
	for name, bad := range map[string]string{
		"dword-overflow": "    ProxyEnable    REG_DWORD    0x100000000\r\n",
		"dword-negative": "    ProxyEnable    REG_DWORD    -1\r\n",
		"server-dword":   "    ProxyServer    REG_DWORD    0x1\r\n",
		"override-multi": "    ProxyOverride    REG_MULTI_SZ    a\r\n",
		"enable-no-val":  "    ProxyEnable    REG_DWORD\r\n",
	} {
		if _, err := parseRegQuery(bad); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
	// A value whose name merely starts with a proxy name is ignored,
	// even when malformed.
	st, err = parseRegQuery("    ProxyServerBackup    REG_BINARY    zz\r\n")
	if err != nil || st.HasServer {
		t.Fatalf("prefix-sharing value must be ignored: %+v %v", st, err)
	}
}

func TestParseMacRouteAndServicesNegatives(t *testing.T) {
	if _, ok := parseDefaultRouteInterface("route: writing to routing socket: not in table\n"); ok {
		t.Fatal("no default route must report not-found")
	}
	if _, ok := parseDefaultRouteInterface("   interface: \n"); ok {
		t.Fatal("empty interface must report not-found")
	}
	// Service names with spaces/parentheses and a missing device line.
	out := "(1) USB 10/100/1000 LAN\n" +
		"(Hardware Port: USB 10/100/1000 LAN, Device: en5)\n" +
		"(2) Wi-Fi (5GHz)\n" +
		"(*) iPhone USB\n" +
		"(Hardware Port: iPhone USB, Device: en6)\n" +
		"garbage line\n(9x) Not A Service\n"
	services := parseNetworkServiceOrder(out)
	if len(services) != 3 {
		t.Fatalf("services %+v", services)
	}
	if services[0].Name != "USB 10/100/1000 LAN" || services[0].Device != "en5" {
		t.Fatalf("service[0] %+v", services[0])
	}
	if services[1].Name != "Wi-Fi (5GHz)" || services[1].Device != "" {
		t.Fatalf("service[1] %+v", services[1])
	}
	if !services[2].Disabled {
		t.Fatalf("service[2] %+v", services[2])
	}
	// Default route on the disabled iPhone service falls back to the
	// first enabled service rather than configuring a disabled one.
	svc, err := pickMacService(services, "en6")
	if err != nil || svc != "USB 10/100/1000 LAN" {
		t.Fatalf("fallback svc %q %v", svc, err)
	}
	if _, err := pickMacService(nil, "en0"); err == nil {
		t.Fatal("no services must error")
	}
}
