package proxy

// Transactional runtime state for system-proxy mutation.
//
// Before this, the only record of "we changed the OS proxy" was
// sysproxy-backup.json: if the process died between writing the backup
// and applying (or mid-restore), the next launch could not tell a
// half-applied change from a clean one, and restore deleted the backup
// without verifying the OS actually went back. runtime-state.json is
// the write-ahead record that closes that hole:
//
//	CLEAN ──▶ PREPARING ──▶ ACTIVE ──▶ RESTORING ──▶ CLEAN
//	              │             │           │
//	              └─────────────┴────▶ FAILED_MANUAL ──▶ RESTORING (retry)
//
// Rules enforced here and in Set/RestoreSystemProxy:
//   - PREPARING (with the original-state snapshot) is persisted BEFORE
//     the OS is touched; ACTIVE only after the apply succeeds.
//   - RESTORING is persisted before the restore mutation; the snapshot
//     and the legacy backup file are deleted only after Verify reads
//     the OS back and it matches the snapshot.
//   - Any failure after mutation starts lands in FAILED_MANUAL with
//     the snapshot retained, so `wcd repair --restore-all` (or the
//     next launch) can retry idempotently; a new Set is refused while
//     a non-CLEAN residue exists instead of recording our own proxy
//     as the "original".
//   - A missing state file is CLEAN (pre-transaction builds); a
//     corrupt one is fail-closed unless a valid legacy backup exists
//     to recover from — state is never guessed.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RuntimePhase is one state of the proxy/certificate transaction.
type RuntimePhase string

const (
	PhaseClean        RuntimePhase = "CLEAN"
	PhasePreparing    RuntimePhase = "PREPARING"
	PhaseActive       RuntimePhase = "ACTIVE"
	PhaseRestoring    RuntimePhase = "RESTORING"
	PhaseFailedManual RuntimePhase = "FAILED_MANUAL"
)

// RuntimeState is the persisted transaction record (runtime-state.json
// next to sysproxy-backup.json). Original is the pre-capture system
// proxy snapshot; it is cleared only on the verified CLEAN write.
// CertFingerprint/CertTrusted and the engine-config fields record the
// other two OS mutations capture can make, so repair --restore-all
// knows everything this app changed even after a crash.
type RuntimeState struct {
	Version          int            `json:"version"`
	Phase            RuntimePhase   `json:"phase"`
	UpdatedAt        time.Time      `json:"updated_at"`
	ProxyAddr        string         `json:"proxy_addr,omitempty"`
	SysProxyBackup   string         `json:"sys_proxy_backup,omitempty"`
	Original         *SysProxyState `json:"original,omitempty"`
	CertFingerprint  string         `json:"cert_fingerprint,omitempty"`
	CertTrusted      bool           `json:"cert_trusted,omitempty"`
	EngineConfigPath string         `json:"engine_config_path,omitempty"`
	EngineBackupPath string         `json:"engine_backup_path,omitempty"`
	LastError        string         `json:"last_error,omitempty"`
}

const runtimeStateVersion = 1

// RuntimeStatePath derives the state file next to the proxy backup.
func RuntimeStatePath(backupPath string) string {
	return filepath.Join(filepath.Dir(backupPath), "runtime-state.json")
}

func (p RuntimePhase) valid() bool {
	switch p {
	case PhaseClean, PhasePreparing, PhaseActive, PhaseRestoring, PhaseFailedManual:
		return true
	}
	return false
}

// canTransition reports whether from→to is a legal move. Same-phase
// rewrites are idempotent (retry/resume) and always allowed.
func canTransition(from, to RuntimePhase) bool {
	if from == to {
		return true
	}
	switch from {
	case PhaseClean:
		// RESTORING from CLEAN is the legacy-backup recovery entry
		// (pre-transaction crash left a backup but no state file).
		return to == PhasePreparing || to == PhaseRestoring
	case PhasePreparing:
		// Apply succeeded, rolled back, restore attempted, or stuck.
		return to == PhaseActive || to == PhaseClean ||
			to == PhaseRestoring || to == PhaseFailedManual
	case PhaseActive:
		return to == PhaseRestoring || to == PhaseFailedManual
	case PhaseRestoring:
		return to == PhaseClean || to == PhaseFailedManual
	case PhaseFailedManual:
		return to == PhaseRestoring // manual repair retry
	}
	return false
}

// LoadRuntimeState reads the state file. Missing file = CLEAN with no
// snapshot (nothing was ever mutated, or a pre-transaction build).
// Corrupt/unknown content is an error: callers must fail closed or
// recover from the legacy backup, never assume CLEAN.
func LoadRuntimeState(path string) (*RuntimeState, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &RuntimeState{Version: runtimeStateVersion, Phase: PhaseClean}, nil
	}
	if err != nil {
		return nil, err
	}
	var st RuntimeState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("runtime-state.json 损坏，拒绝猜测状态: %w", err)
	}
	if st.Version != runtimeStateVersion || !st.Phase.valid() {
		return nil, fmt.Errorf("runtime-state.json 版本/阶段不认识（version=%d phase=%q），拒绝猜测状态",
			st.Version, st.Phase)
	}
	return &st, nil
}

// SaveRuntimeState atomically persists st (temp file + fsync + rename,
// 0600), enforcing the transition table against what is on disk. A
// corrupt existing file may only be overwritten by a recovery write
// flagged via force (repair path, after restoring from the legacy
// backup and verifying); ordinary saves refuse to clobber it.
func SaveRuntimeState(path string, st *RuntimeState) error {
	return saveRuntimeState(path, st, false)
}

func saveRuntimeState(path string, st *RuntimeState, force bool) error {
	if st == nil || !st.Phase.valid() {
		return fmt.Errorf("runtime state 阶段不合法: %v", st)
	}
	if cur, err := LoadRuntimeState(path); err != nil {
		if !force {
			return err
		}
	} else if !canTransition(cur.Phase, st.Phase) {
		return fmt.Errorf("runtime state 非法迁移 %s -> %s", cur.Phase, st.Phase)
	}
	st.Version = runtimeStateVersion
	st.UpdatedAt = time.Now()
	if st.Phase == PhaseClean {
		// The snapshot is dropped only here, and callers reach CLEAN
		// only after Verify — never before.
		st.Original = nil
		st.ProxyAddr = ""
		st.LastError = ""
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".runtime-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Residue reports whether a non-CLEAN transaction (or a legacy backup
// with no state file) is waiting to be recovered. Used at core startup
// and by repair --restore-all to decide whether recovery is needed
// before anything new is mutated.
func Residue(backupPath string) (st *RuntimeState, residue bool, err error) {
	st, err = LoadRuntimeState(RuntimeStatePath(backupPath))
	if err != nil {
		// Corrupt state is residue by definition: something mutated
		// and we cannot prove it was undone.
		return nil, true, err
	}
	if st.Phase != PhaseClean {
		return st, true, nil
	}
	if _, err := os.Stat(backupPath); err == nil {
		return st, true, nil // legacy backup from a crashed older build
	}
	return st, false, nil
}

// MarkRuntimeCert records the CA trust mutation in the state file when
// a transaction exists (best-effort bookkeeping for repair; a missing
// or CLEAN state is left alone so cert-only flows stay file-free).
func MarkRuntimeCert(backupPath, fingerprint string, trusted bool) {
	path := RuntimeStatePath(backupPath)
	st, err := LoadRuntimeState(path)
	if err != nil || st.Phase == PhaseClean {
		return
	}
	st.CertFingerprint = fingerprint
	st.CertTrusted = trusted
	_ = SaveRuntimeState(path, st)
}

// MarkRuntimeEngineConfig records an engineConfig compatibility patch
// in the state file under the same rules as MarkRuntimeCert. When no
// proxy transaction exists it still records, starting a PREPARING-free
// record is not possible (CLEAN->ACTIVE is illegal), so engine-only
// patches keep relying on repair-record.json; this only enriches an
// existing transaction.
func MarkRuntimeEngineConfig(backupPath, configPath, engineBackupPath string) {
	path := RuntimeStatePath(backupPath)
	st, err := LoadRuntimeState(path)
	if err != nil || st.Phase == PhaseClean {
		return
	}
	st.EngineConfigPath = configPath
	st.EngineBackupPath = engineBackupPath
	_ = SaveRuntimeState(path, st)
}

// verifyRestored reads the OS proxy back and compares it with the
// snapshot. Field names (never the user's proxy values) are reported
// on mismatch. macOS cannot clear a server string via networksetup,
// only disable it, so an originally-empty-but-now-present server is
// accepted when that proxy is disabled, exactly as applyMacProxy left
// it; everything else must match exactly, including value presence on
// Windows.
func verifyRestored(original *SysProxyState) error {
	if original == nil {
		return fmt.Errorf("无原始状态快照，无法验证还原")
	}
	cur, err := readSystemProxyFn()
	if err != nil {
		return fmt.Errorf("还原后读回系统代理失败: %w", err)
	}
	var diff []string
	cmp := func(name string, ok bool) {
		if !ok {
			diff = append(diff, name)
		}
	}
	switch sysProxyGOOS() {
	case "windows":
		if original.Version >= 2 {
			cmp("ProxyEnable存在性", cur.HasEnable == original.HasEnable)
			cmp("ProxyServer存在性", cur.HasServer == original.HasServer)
			cmp("ProxyOverride存在性", cur.HasOverride == original.HasOverride)
			if original.HasOverride {
				cmp("ProxyOverride", cur.Override == original.Override)
			}
		}
		cmp("ProxyEnable", cur.Enabled == original.Enabled)
		if original.HasServer || original.Version < 2 {
			cmp("ProxyServer", cur.Server == original.Server)
		}
	case "darwin":
		cmp("网络服务", cur.Service == original.Service)
		if original.MacDetailed {
			cmp("web代理开关", cur.WebEnabled == original.WebEnabled)
			cmp("secure代理开关", cur.SecureEnabled == original.SecureEnabled)
			if original.WebServer != "" || cur.WebEnabled {
				cmp("web代理地址", cur.WebServer == original.WebServer)
			}
			if original.SecureServer != "" || cur.SecureEnabled {
				cmp("secure代理地址", cur.SecureServer == original.SecureServer)
			}
		} else {
			cmp("代理开关", cur.Enabled == original.Enabled)
			if original.Server != "" || cur.Enabled {
				cmp("代理地址", cur.Server == original.Server)
			}
		}
	default:
		return fmt.Errorf("当前系统无法自动验证代理还原")
	}
	if len(diff) > 0 {
		return fmt.Errorf("系统代理还原验证不通过（不一致字段: %s）", strings.Join(diff, "、"))
	}
	return nil
}
