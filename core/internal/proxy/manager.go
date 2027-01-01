package proxy

// SysProxyManager is the system-proxy domain interface (second review,
// §2.2): Snapshot / Apply / Restore / Verify over one contract, so
// orchestration (capture start/stop, repair) does not call the
// Windows-registry and macOS-networksetup implementations directly.
// The adapter below is a thin shell over the transactional
// SetSystemProxy/RestoreSystemProxy state machine in sysproxy.go /
// runtime_state.go — it adds no second mutation path.

import "fmt"

// SysProxyManager is the contract both OS implementations honour.
type SysProxyManager interface {
	// Snapshot reads the current OS proxy state without mutating it.
	Snapshot() (*SysProxyState, error)
	// Apply points the OS proxy at addr (loopback host:port) as a
	// persisted transaction and returns the original state. bypass is
	// the Windows ProxyOverride list; only "" (default "<local>") and
	// "<local>" are supported — anything else is refused explicitly
	// rather than silently ignored.
	Apply(addr, bypass string) (*SysProxyState, error)
	// Restore puts the original state back and verifies it. A nil
	// snapshot means "restore from the persisted transaction/backup"
	// (the normal stop/repair path, idempotent). A non-nil snapshot
	// restores exactly that state directly (recovery tooling that
	// already holds the snapshot); the caller then owns any
	// transaction files.
	Restore(snapshot *SysProxyState) error
	// Verify reads the OS proxy back and errors unless it matches want.
	Verify(want *SysProxyState) error
}

// OSSysProxyManager adapts the transactional implementation.
// BackupPath is the legacy backup file path the transaction is keyed
// on (runtime-state.json sits beside it).
type OSSysProxyManager struct {
	BackupPath string
}

var _ SysProxyManager = (*OSSysProxyManager)(nil)

func (m *OSSysProxyManager) Snapshot() (*SysProxyState, error) {
	if sysProxyGOOS() != "windows" && sysProxyGOOS() != "darwin" {
		// readSystemProxy returns an empty state on other OSes; a
		// snapshot that claims "no proxy" there would be a lie the
		// restore path could act on, so refuse instead.
		return nil, fmt.Errorf("当前系统不支持自动读取系统代理快照，需手动设置")
	}
	return readSystemProxyFn()
}

func (m *OSSysProxyManager) Apply(addr, bypass string) (*SysProxyState, error) {
	if bypass != "" && bypass != "<local>" {
		return nil, fmt.Errorf("自定义代理 bypass 列表暂不支持（拒绝静默忽略）: %q", bypass)
	}
	if m.BackupPath == "" {
		return nil, fmt.Errorf("系统代理备份路径为空")
	}
	return SetSystemProxy(addr, m.BackupPath)
}

func (m *OSSysProxyManager) Restore(snapshot *SysProxyState) error {
	if snapshot == nil {
		if m.BackupPath == "" {
			return fmt.Errorf("系统代理备份路径为空")
		}
		return RestoreSystemProxy(m.BackupPath)
	}
	if err := restoreStateFn(snapshot); err != nil {
		return err
	}
	return verifyRestored(snapshot)
}

func (m *OSSysProxyManager) Verify(want *SysProxyState) error {
	return verifyRestored(want)
}
