package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func runSysCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Test hooks for the OS mutation surface. Production values are the
// real implementations; tests substitute an in-memory OS so the
// transaction state machine (PREPARING/ACTIVE/RESTORING/FAILED_MANUAL,
// verify-before-delete, crash residue) is exercised on any platform.
var (
	sysProxyGOOS      = func() string { return runtime.GOOS }
	readSystemProxyFn = readSystemProxy
	restoreStateFn    = restoreState
	applyOurProxyFn   = applyOurProxy
)

// validateProxyAddr requires a loopback host:port (our own proxy).
func validateProxyAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("代理地址不合法: %q", addr)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("代理端口不合法: %q", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("系统代理只能指向本机回环地址: %q", addr)
	}
	return nil
}

// SysProxyState records the user's original system proxy for exact
// restore. Has* distinguishes "value absent" from "value present but
// empty" on Windows; Version 0 backups (written by older builds, which
// never touched ProxyOverride) are restored with legacy semantics.
type SysProxyState struct {
	Version  int    `json:"version,omitempty"`
	Enabled  bool   `json:"enabled"`
	Server   string `json:"server,omitempty"`
	Override string `json:"override,omitempty"` // Windows ProxyOverride
	Service  string `json:"service,omitempty"`  // macOS network service

	HasEnable   bool `json:"has_enable,omitempty"`
	HasServer   bool `json:"has_server,omitempty"`
	HasOverride bool `json:"has_override,omitempty"`

	// macOS detailed state: web and secure proxies may differ, and
	// Set overwrites both, so both are backed up. Enabled/Server
	// mirror the secure proxy for display/back-compat.
	MacDetailed   bool   `json:"mac_detailed,omitempty"`
	WebEnabled    bool   `json:"web_enabled,omitempty"`
	WebServer     string `json:"web_server,omitempty"`
	SecureEnabled bool   `json:"secure_enabled,omitempty"`
	SecureServer  string `json:"secure_server,omitempty"`
}

// applyOurProxy points the OS proxy at addr (both web+secure on macOS,
// enable+server+override on Windows).
func applyOurProxy(addr string, original *SysProxyState) error {
	switch sysProxyGOOS() {
	case "windows":
		return applyWindowsProxy(SysProxyState{
			Version: 2, Enabled: true, Server: addr, Override: "<local>",
			HasEnable: true, HasServer: true, HasOverride: true,
		})
	case "darwin":
		return applyMacProxy(original.Service, true, addr, true, addr)
	default:
		return fmt.Errorf("当前系统需手动设置代理为 %s", addr)
	}
}

// SetSystemProxy points the OS proxy at addr as a persisted transaction
// (see runtime_state.go): the original state is snapshotted to
// runtime-state.json in PREPARING before the OS is touched, ACTIVE is
// written only after the apply succeeds, and a failed apply rolls back
// and verifies before returning to CLEAN. The legacy backup file is
// still written for older builds / repair tooling. A non-CLEAN residue
// from a crashed session refuses a new Set (recover first via
// RestoreSystemProxy / `wcd repair --restore-all`) instead of recording
// our own proxy as the "original"; re-Set of the same addr while
// ACTIVE is idempotent. Windows uses the registry via reg.exe plus a
// WinINet refresh; macOS uses networksetup on the default-route
// service. Other OSes return an error before writing anything.
func SetSystemProxy(addr, backupPath string) (*SysProxyState, error) {
	if err := validateProxyAddr(addr); err != nil {
		return nil, err
	}
	if backupPath == "" {
		return nil, fmt.Errorf("系统代理备份路径为空")
	}
	if sysProxyGOOS() != "windows" && sysProxyGOOS() != "darwin" {
		return nil, fmt.Errorf("当前系统需手动设置代理为 %s", addr)
	}
	statePath := RuntimeStatePath(backupPath)
	existing, residue, rerr := Residue(backupPath)
	if rerr != nil {
		return nil, fmt.Errorf("上次代理事务状态损坏，先运行 wcd repair --restore-all 恢复: %w", rerr)
	}
	if residue {
		if existing.Phase == PhaseActive && existing.ProxyAddr == addr && existing.Original != nil {
			return existing.Original, nil // idempotent re-Set
		}
		return nil, fmt.Errorf("存在未恢复的代理事务残留（阶段 %s），先运行 wcd repair --restore-all 还原后再开始捕获", existing.Phase)
	}
	st, err := readSystemProxyFn()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(backupPath), 0o700); err != nil {
		return nil, err
	}
	// Write-ahead: PREPARING + snapshot durable before any OS mutation,
	// so a crash from here on is detectable and recoverable.
	tx := &RuntimeState{
		Phase: PhasePreparing, ProxyAddr: addr,
		SysProxyBackup: backupPath, Original: st,
	}
	if err := SaveRuntimeState(statePath, tx); err != nil {
		return nil, fmt.Errorf("写入代理事务状态失败，未改动系统代理: %w", err)
	}
	// Legacy backup file (older builds / external repair read it).
	// Residue() above guarantees none exists, so O_EXCL cannot clobber
	// an earlier original.
	b, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(backupPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		tx.Phase = PhaseFailedManual
		tx.LastError = err.Error()
		SaveRuntimeState(statePath, tx)
		return nil, err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(backupPath)
		tx.Phase = PhaseFailedManual
		tx.LastError = err.Error()
		SaveRuntimeState(statePath, tx)
		return nil, err
	}
	if err := f.Close(); err != nil {
		os.Remove(backupPath)
		tx.Phase = PhaseFailedManual
		tx.LastError = err.Error()
		SaveRuntimeState(statePath, tx)
		return nil, err
	}

	if applyErr := applyOurProxyFn(addr, st); applyErr != nil {
		// Roll back and verify; only a verified rollback returns to
		// CLEAN and drops the backup. Anything else keeps snapshot +
		// backup in FAILED_MANUAL for repair --restore-all.
		if rbErr := restoreStateFn(st); rbErr != nil {
			tx.Phase = PhaseFailedManual
			tx.LastError = fmt.Sprintf("设置失败且回滚失败: %v / %v", applyErr, rbErr)
			SaveRuntimeState(statePath, tx)
			return nil, fmt.Errorf("设置系统代理失败: %v（回滚也失败: %v，事务快照保留，可运行 wcd repair --restore-all）", applyErr, rbErr)
		}
		if vErr := verifyRestored(st); vErr != nil {
			tx.Phase = PhaseFailedManual
			tx.LastError = vErr.Error()
			SaveRuntimeState(statePath, tx)
			return nil, fmt.Errorf("设置系统代理失败: %v（回滚验证未通过: %v，事务快照保留）", applyErr, vErr)
		}
		os.Remove(backupPath)
		tx.Phase = PhaseClean
		if err := SaveRuntimeState(statePath, tx); err != nil {
			return nil, fmt.Errorf("系统代理已回滚验证，但写 CLEAN 状态失败: %w", err)
		}
		return nil, applyErr
	}
	tx.Phase = PhaseActive
	if err := SaveRuntimeState(statePath, tx); err != nil {
		// The OS now points at us but ACTIVE is not durable; PREPARING
		// + snapshot on disk still lets recovery restore exactly.
		return nil, fmt.Errorf("系统代理已设置但写 ACTIVE 状态失败（PREPARING 快照保留，可还原）: %w", err)
	}
	return st, nil
}

// RestoreSystemProxy reverses SetSystemProxy transactionally and
// idempotently: RESTORING is persisted first, the snapshot (state file
// first, legacy backup as fallback for pre-transaction builds or a
// corrupt state file) is applied, the OS is read back and verified,
// and only then are backup + snapshot deleted and CLEAN written. Any
// failure lands in FAILED_MANUAL with the snapshot retained for retry.
// Nothing to restore (CLEAN, no backup) is success, and a proxy we did
// not set is never touched.
func RestoreSystemProxy(backupPath string) error {
	if backupPath == "" {
		return fmt.Errorf("系统代理备份路径为空")
	}
	statePath := RuntimeStatePath(backupPath)
	tx, loadErr := LoadRuntimeState(statePath)

	// Resolve the snapshot: transaction state wins; legacy backup is
	// the fallback (older build, or state file corrupt/missing).
	var original *SysProxyState
	backupExists := false
	if b, err := os.ReadFile(backupPath); err == nil {
		backupExists = true
		var legacy SysProxyState
		if err := json.Unmarshal(b, &legacy); err != nil {
			if loadErr != nil || tx.Original == nil {
				return fmt.Errorf("系统代理备份损坏且无事务快照，拒绝猜测还原（请手动检查系统代理）: %w", err)
			}
		} else {
			original = &legacy
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if loadErr == nil && tx.Original != nil {
		original = tx.Original
	}
	if original == nil {
		if loadErr != nil {
			return fmt.Errorf("代理事务状态损坏且无可用备份，拒绝猜测还原（请手动检查系统代理后删除 %s）: %w", statePath, loadErr)
		}
		if tx.Phase == PhaseClean && !backupExists {
			return nil // idempotent: nothing was mutated / already restored
		}
		return fmt.Errorf("代理事务处于 %s 但快照缺失，拒绝猜测还原（请手动检查系统代理）", tx.Phase)
	}
	if sysProxyGOOS() != "windows" && sysProxyGOOS() != "darwin" {
		return fmt.Errorf("当前系统需手动还原代理")
	}

	if loadErr != nil {
		// Recovering from the legacy backup despite a corrupt state
		// file: rebuild a RESTORING record over it (force write).
		tx = &RuntimeState{Phase: PhaseRestoring, SysProxyBackup: backupPath, Original: original}
		if err := saveRuntimeState(statePath, tx, true); err != nil {
			return err
		}
	} else {
		tx.Phase = PhaseRestoring
		tx.Original = original
		tx.SysProxyBackup = backupPath
		if err := SaveRuntimeState(statePath, tx); err != nil {
			return err
		}
	}

	fail := func(err error) error {
		tx.Phase = PhaseFailedManual
		tx.LastError = err.Error()
		SaveRuntimeState(statePath, tx)
		return fmt.Errorf("%v（事务快照保留，可重试或运行 wcd repair --restore-all）", err)
	}
	if err := restoreStateFn(original); err != nil {
		return fail(fmt.Errorf("还原系统代理失败: %w", err))
	}
	// Verify before deleting anything: a restore that did not take
	// effect must keep its snapshot for another attempt.
	if err := verifyRestored(original); err != nil {
		return fail(err)
	}
	if backupExists {
		if err := os.Remove(backupPath); err != nil {
			return fail(fmt.Errorf("系统代理已还原验证，但删除备份失败: %w", err))
		}
	}
	tx.Phase = PhaseClean
	if err := SaveRuntimeState(statePath, tx); err != nil {
		return fmt.Errorf("系统代理已还原验证，但写 CLEAN 状态失败: %w", err)
	}
	return nil
}

func restoreState(st *SysProxyState) error {
	switch sysProxyGOOS() {
	case "windows":
		return applyWindowsProxy(*st)
	case "darwin":
		if st.Service == "" {
			return fmt.Errorf("系统代理备份缺少网络服务名，拒绝还原")
		}
		if st.MacDetailed {
			return applyMacProxy(st.Service, st.WebEnabled, st.WebServer, st.SecureEnabled, st.SecureServer)
		}
		// Legacy backup: only the secure proxy was recorded. Restore
		// its server (even when disabled, so our address is not left
		// behind) and apply the recorded state to both proxies.
		return applyMacProxy(st.Service, st.Enabled, st.Server, st.Enabled, st.Server)
	default:
		return fmt.Errorf("当前系统需手动还原代理")
	}
}

// --- Windows ---

const regInternetSettings = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// applyWindowsProxy writes the exact state: present values are set,
// absent values (Version>=2 backups) are deleted, then WinINet is
// notified so running applications pick the change up. Legacy backups
// (Version 0) never recorded ProxyOverride, so it is left untouched.
func applyWindowsProxy(st SysProxyState) error {
	if st.Version >= 2 {
		if st.HasServer {
			if err := regSet("ProxyServer", st.Server); err != nil {
				return err
			}
		} else if err := regDelete("ProxyServer"); err != nil {
			return err
		}
		if st.HasOverride {
			if err := regSet("ProxyOverride", st.Override); err != nil {
				return err
			}
		} else if err := regDelete("ProxyOverride"); err != nil {
			return err
		}
		if st.HasEnable {
			v := 0
			if st.Enabled {
				v = 1
			}
			if err := regSetDWORD("ProxyEnable", v); err != nil {
				return err
			}
		} else if err := regDelete("ProxyEnable"); err != nil {
			return err
		}
	} else {
		if st.Server != "" {
			if err := regSet("ProxyServer", st.Server); err != nil {
				return err
			}
		}
		v := 0
		if st.Enabled {
			v = 1
		}
		if err := regSetDWORD("ProxyEnable", v); err != nil {
			return err
		}
	}
	if err := refreshWinINet(); err != nil {
		return fmt.Errorf("WinINet 刷新失败（注册表已写入，运行中的应用可能未感知）: %w", err)
	}
	return nil
}

func regSet(name, value string) error {
	out, err := runSysCmd("reg", "add", regInternetSettings,
		"/v", name, "/t", "REG_SZ", "/d", value, "/f")
	if err != nil {
		return fmt.Errorf("reg add %s: %v %s", name, err, out)
	}
	return nil
}

func regSetDWORD(name string, value int) error {
	out, err := runSysCmd("reg", "add", regInternetSettings,
		"/v", name, "/t", "REG_DWORD", "/d", fmt.Sprint(value), "/f")
	if err != nil {
		return fmt.Errorf("reg add %s: %v %s", name, err, out)
	}
	return nil
}

// regDelete removes a value; an already-absent value is the desired
// end state, not an error (checked by query, since reg.exe error text
// is localized and cannot be matched reliably).
func regDelete(name string) error {
	if _, err := runSysCmd("reg", "query", regInternetSettings, "/v", name); err != nil {
		return nil
	}
	out, err := runSysCmd("reg", "delete", regInternetSettings, "/v", name, "/f")
	if err != nil {
		return fmt.Errorf("reg delete %s: %v %s", name, err, out)
	}
	return nil
}

// parseRegQuery strictly parses `reg query` output for the three proxy
// values. Values may contain spaces (e.g. a ProxyOverride list), so
// only the name and type tokens are split off and the remainder is the
// value verbatim. Malformed proxy values are an error, never silently
// treated as "no proxy" (that would back up a wrong original state).
func parseRegQuery(out string) (*SysProxyState, error) {
	st := &SysProxyState{Version: 2}
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimLeft(line, " \t")
		for _, name := range []string{"ProxyEnable", "ProxyServer", "ProxyOverride"} {
			if !strings.HasPrefix(trimmed, name) {
				continue
			}
			rest := trimmed[len(name):]
			if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
				continue // a different value sharing the prefix
			}
			if seen[name] {
				return nil, fmt.Errorf("reg query 输出中 %s 重复，拒绝备份", name)
			}
			seen[name] = true
			rest = strings.TrimLeft(rest, " \t")
			typ, value, _ := strings.Cut(rest, " ")
			if strings.Contains(typ, "\t") {
				typ, value, _ = strings.Cut(rest, "\t")
			}
			value = strings.Trim(value, " \t")
			switch name {
			case "ProxyEnable":
				if typ != "REG_DWORD" {
					return nil, fmt.Errorf("ProxyEnable 类型异常: %s", typ)
				}
				n, err := strconv.ParseUint(value, 0, 32)
				if err != nil {
					return nil, fmt.Errorf("ProxyEnable 值不合法: %q", value)
				}
				st.Enabled = n != 0
				st.HasEnable = true
			case "ProxyServer", "ProxyOverride":
				if typ != "REG_SZ" && typ != "REG_EXPAND_SZ" {
					return nil, fmt.Errorf("%s 类型异常: %s", name, typ)
				}
				if name == "ProxyServer" {
					st.Server, st.HasServer = value, true
				} else {
					st.Override, st.HasOverride = value, true
				}
			}
		}
	}
	return st, nil
}

// --- macOS ---

type macService struct {
	Name     string
	Device   string
	Disabled bool
}

// parseNetworkServiceOrder parses `networksetup -listnetworkserviceorder`:
//
//	(1) Wi-Fi
//	(Hardware Port: Wi-Fi, Device: en0)
//	(*) Bluetooth PAN
//	(Hardware Port: Bluetooth PAN, Device: en3)
func parseNetworkServiceOrder(out string) []macService {
	var services []macService
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "(Hardware Port:") {
			if len(services) > 0 {
				if _, dev, ok := strings.Cut(line, "Device:"); ok {
					services[len(services)-1].Device = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(dev), ")"))
				}
			}
			continue
		}
		if !strings.HasPrefix(line, "(") {
			continue
		}
		head, name, ok := strings.Cut(line[1:], ") ")
		if !ok {
			continue
		}
		svc := macService{Name: strings.TrimSpace(name), Disabled: head == "*"}
		if head != "*" {
			if _, err := strconv.Atoi(head); err != nil {
				continue
			}
		}
		services = append(services, svc)
	}
	return services
}

// parseDefaultRouteInterface extracts "interface: en0" from
// `route -n get default` output.
func parseDefaultRouteInterface(out string) (string, bool) {
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "interface" {
			if iface := strings.TrimSpace(v); iface != "" {
				return iface, true
			}
		}
	}
	return "", false
}

// pickMacService chooses the service carrying the default route (the
// active interface), not merely the first enabled one. Without route
// information (offline) it falls back to the first enabled service.
func pickMacService(services []macService, iface string) (string, error) {
	if iface != "" {
		for _, svc := range services {
			if svc.Device == iface && !svc.Disabled {
				return svc.Name, nil
			}
		}
	}
	for _, svc := range services {
		if !svc.Disabled {
			return svc.Name, nil
		}
	}
	return "", fmt.Errorf("未找到可用的网络服务")
}

// parseMacProxy parses `networksetup -getwebproxy/-getsecurewebproxy`.
func parseMacProxy(out string) (enabled bool, server string, err error) {
	var host, port string
	sawEnabled := false
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Enabled":
			sawEnabled = true
			switch v {
			case "Yes":
				enabled = true
			case "No":
				enabled = false
			default:
				return false, "", fmt.Errorf("networksetup Enabled 值异常: %q", v)
			}
		case "Server":
			host = v
		case "Port":
			port = v
		}
	}
	if !sawEnabled {
		return false, "", fmt.Errorf("networksetup 输出缺少 Enabled")
	}
	if host != "" {
		n, perr := strconv.Atoi(port)
		if perr != nil || n < 1 || n > 65535 {
			return false, "", fmt.Errorf("networksetup 代理端口不合法: %q", port)
		}
		server = net.JoinHostPort(host, port)
	}
	return enabled, server, nil
}

// applyMacProxy sets web+secure proxy servers (when non-empty; an
// originally-empty server cannot be cleared via networksetup, only
// disabled, which the state write below does) and their on/off states.
func applyMacProxy(service string, webEnabled bool, webServer string, secureEnabled bool, secureServer string) error {
	for _, item := range []struct{ kind, server string }{
		{"-setwebproxy", webServer},
		{"-setsecurewebproxy", secureServer},
	} {
		if item.server == "" {
			continue
		}
		host, port, err := net.SplitHostPort(item.server)
		if err != nil {
			return fmt.Errorf("备份中的代理地址不合法: %q", item.server)
		}
		if out, err := runSysCmd("networksetup", item.kind, service, host, port); err != nil {
			return fmt.Errorf("networksetup %s: %v %s", item.kind, err, out)
		}
	}
	for _, item := range []struct {
		kind    string
		enabled bool
	}{
		{"-setwebproxystate", webEnabled},
		{"-setsecurewebproxystate", secureEnabled},
	} {
		state := "off"
		if item.enabled {
			state = "on"
		}
		if out, err := runSysCmd("networksetup", item.kind, service, state); err != nil {
			return fmt.Errorf("networksetup %s: %v %s", item.kind, err, out)
		}
	}
	return nil
}

func readSystemProxy() (*SysProxyState, error) {
	switch sysProxyGOOS() {
	case "windows":
		out, err := runSysCmd("reg", "query", regInternetSettings)
		if err != nil {
			return nil, fmt.Errorf("reg query 读取系统代理失败: %v %s", err, out)
		}
		return parseRegQuery(string(out))
	case "darwin":
		out, err := runSysCmd("networksetup", "-listnetworkserviceorder")
		if err != nil {
			return nil, fmt.Errorf("networksetup 列出网络服务失败: %v %s", err, out)
		}
		iface := ""
		if routeOut, rerr := runSysCmd("route", "-n", "get", "default"); rerr == nil {
			iface, _ = parseDefaultRouteInterface(string(routeOut))
		}
		svc, err := pickMacService(parseNetworkServiceOrder(string(out)), iface)
		if err != nil {
			return nil, err
		}
		st := &SysProxyState{Version: 2, Service: svc, MacDetailed: true}
		webOut, err := runSysCmd("networksetup", "-getwebproxy", svc)
		if err != nil {
			return nil, fmt.Errorf("networksetup -getwebproxy: %v %s", err, webOut)
		}
		if st.WebEnabled, st.WebServer, err = parseMacProxy(string(webOut)); err != nil {
			return nil, err
		}
		secOut, err := runSysCmd("networksetup", "-getsecurewebproxy", svc)
		if err != nil {
			return nil, fmt.Errorf("networksetup -getsecurewebproxy: %v %s", err, secOut)
		}
		if st.SecureEnabled, st.SecureServer, err = parseMacProxy(string(secOut)); err != nil {
			return nil, err
		}
		st.Enabled, st.Server = st.SecureEnabled, st.SecureServer
		return st, nil
	default:
		return &SysProxyState{}, nil
	}
}
