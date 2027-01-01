package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fakeOS is an in-memory Windows-style system proxy for transaction
// tests: current is what readSystemProxyFn returns, restoreStateFn
// writes it, applyOurProxyFn points it at our proxy. failApply /
// failRestore / lieOnVerify inject the crash/failure points.
type fakeOS struct {
	current      SysProxyState
	failApply    bool
	failRestore  bool
	lieOnVerify  bool // restore "succeeds" but OS keeps our proxy
	restoreCalls int
}

func installFakeOS(t *testing.T, original SysProxyState) *fakeOS {
	t.Helper()
	f := &fakeOS{current: original}
	oldGOOS, oldRead, oldRestore, oldApply := sysProxyGOOS, readSystemProxyFn, restoreStateFn, applyOurProxyFn
	sysProxyGOOS = func() string { return "windows" }
	readSystemProxyFn = func() (*SysProxyState, error) {
		c := f.current
		return &c, nil
	}
	restoreStateFn = func(st *SysProxyState) error {
		f.restoreCalls++
		if f.failRestore {
			return errors.New("restore boom")
		}
		if !f.lieOnVerify {
			f.current = *st
		}
		return nil
	}
	applyOurProxyFn = func(addr string, _ *SysProxyState) error {
		if f.failApply {
			// Partial apply then failure: the hard rollback case.
			f.current = SysProxyState{Version: 2, Enabled: true, Server: addr,
				Override: "<local>", HasEnable: true, HasServer: true, HasOverride: true}
			return errors.New("apply boom")
		}
		f.current = SysProxyState{Version: 2, Enabled: true, Server: addr,
			Override: "<local>", HasEnable: true, HasServer: true, HasOverride: true}
		return nil
	}
	t.Cleanup(func() {
		sysProxyGOOS, readSystemProxyFn, restoreStateFn, applyOurProxyFn =
			oldGOOS, oldRead, oldRestore, oldApply
	})
	return f
}

var testOriginal = SysProxyState{
	Version: 2, Enabled: true, Server: "corp.example:3128",
	Override: "*.example.com", HasEnable: true, HasServer: true, HasOverride: true,
}

func phaseOf(t *testing.T, backup string) RuntimePhase {
	t.Helper()
	st, err := LoadRuntimeState(RuntimeStatePath(backup))
	if err != nil {
		t.Fatal(err)
	}
	return st.Phase
}

// Happy path: PREPARING snapshot -> ACTIVE -> RESTORING -> verified
// CLEAN, backup removed only at the end, OS back to the original.
func TestRuntimeTxSetRestoreVerifiedClean(t *testing.T) {
	f := installFakeOS(t, testOriginal)
	backup := filepath.Join(t.TempDir(), "sysproxy-backup.json")

	if _, err := SetSystemProxy("127.0.0.1:18080", backup); err != nil {
		t.Fatal(err)
	}
	if phaseOf(t, backup) != PhaseActive {
		t.Fatalf("phase after set = %s", phaseOf(t, backup))
	}
	st, _ := LoadRuntimeState(RuntimeStatePath(backup))
	if st.Original == nil || st.Original.Server != testOriginal.Server {
		t.Fatalf("snapshot lost: %+v", st)
	}
	if _, err := os.Stat(backup); err != nil {
		t.Fatal("legacy backup must exist while ACTIVE")
	}
	// Idempotent re-Set of the same addr; different addr refused.
	if _, err := SetSystemProxy("127.0.0.1:18080", backup); err != nil {
		t.Fatalf("idempotent re-set: %v", err)
	}
	if _, err := SetSystemProxy("127.0.0.1:19090", backup); err == nil {
		t.Fatal("second Set with different addr over residue must be refused")
	}

	if err := RestoreSystemProxy(backup); err != nil {
		t.Fatal(err)
	}
	if phaseOf(t, backup) != PhaseClean {
		t.Fatalf("phase after restore = %s", phaseOf(t, backup))
	}
	if f.current != testOriginal {
		t.Fatalf("OS not restored: %+v", f.current)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatal("backup must be deleted after verified restore")
	}
	st, _ = LoadRuntimeState(RuntimeStatePath(backup))
	if st.Original != nil {
		t.Fatal("snapshot must be cleared only on verified CLEAN")
	}
	// Idempotent second restore.
	if err := RestoreSystemProxy(backup); err != nil {
		t.Fatalf("idempotent restore: %v", err)
	}
}

// Crash residue: process died in PREPARING/ACTIVE (state + backup on
// disk, OS pointing at a dead proxy). A fresh Set is refused; restore
// recovers exactly, then Set works again.
func TestRuntimeTxCrashResidueRecovery(t *testing.T) {
	f := installFakeOS(t, testOriginal)
	dir := t.TempDir()
	backup := filepath.Join(dir, "sysproxy-backup.json")
	// Simulate the crash: PREPARING persisted, OS already mutated.
	tx := &RuntimeState{Phase: PhasePreparing, ProxyAddr: "127.0.0.1:18080",
		SysProxyBackup: backup, Original: &testOriginal}
	if err := SaveRuntimeState(RuntimeStatePath(backup), tx); err != nil {
		t.Fatal(err)
	}
	f.current = SysProxyState{Version: 2, Enabled: true, Server: "127.0.0.1:18080",
		Override: "<local>", HasEnable: true, HasServer: true, HasOverride: true}

	if _, residue, err := Residue(backup); err != nil || !residue {
		t.Fatalf("residue detection: %v %v", residue, err)
	}
	if _, err := SetSystemProxy("127.0.0.1:18081", backup); err == nil {
		t.Fatal("Set over crash residue must be refused")
	}
	if err := RestoreSystemProxy(backup); err != nil {
		t.Fatalf("crash recovery restore: %v", err)
	}
	if f.current != testOriginal || phaseOf(t, backup) != PhaseClean {
		t.Fatalf("not recovered: %+v phase %s", f.current, phaseOf(t, backup))
	}
	if _, err := SetSystemProxy("127.0.0.1:18081", backup); err != nil {
		t.Fatalf("Set after recovery: %v", err)
	}
}

// Verify gate: restore claims success but the OS still points at us.
// Snapshot + backup must survive in FAILED_MANUAL; a retry that really
// restores then verifies and cleans up.
func TestRuntimeTxVerifyFailureKeepsSnapshot(t *testing.T) {
	f := installFakeOS(t, testOriginal)
	backup := filepath.Join(t.TempDir(), "sysproxy-backup.json")
	if _, err := SetSystemProxy("127.0.0.1:18080", backup); err != nil {
		t.Fatal(err)
	}
	f.lieOnVerify = true
	if err := RestoreSystemProxy(backup); err == nil {
		t.Fatal("unverified restore must fail")
	}
	if phaseOf(t, backup) != PhaseFailedManual {
		t.Fatalf("phase = %s, want FAILED_MANUAL", phaseOf(t, backup))
	}
	st, _ := LoadRuntimeState(RuntimeStatePath(backup))
	if st.Original == nil {
		t.Fatal("snapshot must be retained after verify failure")
	}
	if _, err := os.Stat(backup); err != nil {
		t.Fatal("backup must be retained after verify failure")
	}
	f.lieOnVerify = false
	if err := RestoreSystemProxy(backup); err != nil {
		t.Fatalf("retry from FAILED_MANUAL: %v", err)
	}
	if phaseOf(t, backup) != PhaseClean || f.current != testOriginal {
		t.Fatal("retry must verify and clean")
	}
}

// Apply failure with partial mutation: rollback + verify returns to
// CLEAN and drops the backup; rollback failure keeps FAILED_MANUAL.
func TestRuntimeTxApplyFailureRollback(t *testing.T) {
	f := installFakeOS(t, testOriginal)
	f.failApply = true
	backup := filepath.Join(t.TempDir(), "sysproxy-backup.json")
	if _, err := SetSystemProxy("127.0.0.1:18080", backup); err == nil {
		t.Fatal("apply failure must surface")
	}
	if phaseOf(t, backup) != PhaseClean || f.current != testOriginal {
		t.Fatalf("verified rollback must end CLEAN at original: phase %s cur %+v",
			phaseOf(t, backup), f.current)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatal("backup must be dropped after verified rollback")
	}

	f.failRestore = true
	if _, err := SetSystemProxy("127.0.0.1:18080", backup); err == nil {
		t.Fatal("apply+rollback failure must surface")
	}
	if phaseOf(t, backup) != PhaseFailedManual {
		t.Fatalf("phase = %s, want FAILED_MANUAL", phaseOf(t, backup))
	}
	f.failApply, f.failRestore = false, false
	if err := RestoreSystemProxy(backup); err != nil {
		t.Fatalf("manual repair retry: %v", err)
	}
	if phaseOf(t, backup) != PhaseClean || f.current != testOriginal {
		t.Fatal("repair retry must verify and clean")
	}
}

// Legacy backup with no state file (pre-transaction crash) restores
// from the backup; corrupt state + valid backup recovers the same way;
// corrupt state + no backup fails closed without touching the OS.
func TestRuntimeTxLegacyAndCorruptRecovery(t *testing.T) {
	f := installFakeOS(t, testOriginal)
	dir := t.TempDir()
	backup := filepath.Join(dir, "sysproxy-backup.json")
	os.WriteFile(backup, []byte(`{"version":2,"enabled":true,"server":"corp.example:3128","override":"*.example.com","has_enable":true,"has_server":true,"has_override":true}`), 0o600)
	f.current = SysProxyState{Version: 2, Enabled: true, Server: "127.0.0.1:18080",
		Override: "<local>", HasEnable: true, HasServer: true, HasOverride: true}
	if err := RestoreSystemProxy(backup); err != nil {
		t.Fatalf("legacy backup restore: %v", err)
	}
	if f.current != testOriginal || phaseOf(t, backup) != PhaseClean {
		t.Fatal("legacy restore must verify and clean")
	}

	// Corrupt state + valid backup.
	os.WriteFile(backup, []byte(`{"version":2,"enabled":true,"server":"corp.example:3128","override":"*.example.com","has_enable":true,"has_server":true,"has_override":true}`), 0o600)
	os.WriteFile(RuntimeStatePath(backup), []byte("{corrupt"), 0o600)
	f.current.Server = "127.0.0.1:18080"
	if err := RestoreSystemProxy(backup); err != nil {
		t.Fatalf("corrupt-state recovery from backup: %v", err)
	}
	if phaseOf(t, backup) != PhaseClean {
		t.Fatal("recovery must end CLEAN")
	}

	// Corrupt state, no backup: fail closed, OS untouched.
	os.WriteFile(RuntimeStatePath(backup), []byte("{corrupt"), 0o600)
	before := f.current
	calls := f.restoreCalls
	if err := RestoreSystemProxy(backup); err == nil {
		t.Fatal("corrupt state without backup must fail closed")
	}
	if f.current != before || f.restoreCalls != calls {
		t.Fatal("fail-closed path must not mutate the OS")
	}
	if _, err := SetSystemProxy("127.0.0.1:18080", backup); err == nil {
		t.Fatal("Set over corrupt state must be refused")
	}
}

func TestRuntimeStateTransitionTable(t *testing.T) {
	legal := [][2]RuntimePhase{
		{PhaseClean, PhasePreparing}, {PhasePreparing, PhaseActive},
		{PhasePreparing, PhaseClean}, {PhaseActive, PhaseRestoring},
		{PhaseRestoring, PhaseClean}, {PhaseRestoring, PhaseFailedManual},
		{PhaseFailedManual, PhaseRestoring}, {PhaseActive, PhaseActive},
	}
	for _, c := range legal {
		if !canTransition(c[0], c[1]) {
			t.Errorf("%s->%s must be legal", c[0], c[1])
		}
	}
	illegal := [][2]RuntimePhase{
		{PhaseClean, PhaseActive},
		{PhaseActive, PhaseClean}, {PhaseActive, PhasePreparing},
		{PhaseFailedManual, PhaseClean}, {PhaseFailedManual, PhaseActive},
	}
	for _, c := range illegal {
		if canTransition(c[0], c[1]) {
			t.Errorf("%s->%s must be illegal", c[0], c[1])
		}
	}
	// Save enforces the table against disk.
	path := filepath.Join(t.TempDir(), "runtime-state.json")
	if err := SaveRuntimeState(path, &RuntimeState{Phase: PhaseActive}); err == nil {
		t.Fatal("CLEAN->ACTIVE save must be refused")
	}
}
