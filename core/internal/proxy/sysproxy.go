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
	"strings"
	"time"
)

func runSysCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// validateProxyAddr requires a loopback host:port (our own proxy).
func validateProxyAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("代理地址不合法: %q", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("系统代理只能指向本机回环地址: %q", addr)
	}
	return nil
}

// SysProxyState records the user's original system proxy for exact restore.
type SysProxyState struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server,omitempty"`
	Service string `json:"service,omitempty"` // macOS network service
}

// SetSystemProxy points the OS proxy at addr, backing up prior state to
// backupPath. RestoreSystemProxy puts it back. Windows uses the registry
// via reg.exe; macOS uses networksetup. Other OSes return an error and the
// user can set the proxy manually (address is shown in the UI).
func SetSystemProxy(addr, backupPath string) (*SysProxyState, error) {
	if err := validateProxyAddr(addr); err != nil {
		return nil, err
	}
	if backupPath == "" {
		return nil, fmt.Errorf("系统代理备份路径为空")
	}
	st, err := readSystemProxy()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(backupPath), 0o700); err != nil {
		return nil, err
	}
	// Never overwrite an existing backup: a second Set would otherwise
	// record our own proxy as the "original" and restore would strand
	// the user pointing at a dead proxy.
	if _, err := os.Stat(backupPath); os.IsNotExist(err) {
		b, _ := json.Marshal(st)
		f, err := os.OpenFile(backupPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(b); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	switch runtime.GOOS {
	case "windows":
		if err := regSet("ProxyServer", addr); err != nil {
			return nil, err
		}
		return st, regSetDWORD("ProxyEnable", 1)
	case "darwin":
		svc := st.Service
		host, port, _ := strings.Cut(addr, ":")
		for _, kind := range []string{"-setwebproxy", "-setsecurewebproxy"} {
			if out, err := runSysCmd("networksetup", kind, svc, host, port); err != nil {
				return nil, fmt.Errorf("networksetup %s: %v %s", kind, err, out)
			}
		}
		for _, kind := range []string{"-setwebproxystate", "-setsecurewebproxystate"} {
			if out, err := runSysCmd("networksetup", kind, svc, "on"); err != nil {
				return nil, fmt.Errorf("networksetup %s: %v %s", kind, err, out)
			}
		}
		return st, nil
	default:
		return nil, fmt.Errorf("当前系统需手动设置代理为 %s", addr)
	}
}

func RestoreSystemProxy(backupPath string) error {
	b, err := os.ReadFile(backupPath)
	if err != nil {
		return err
	}
	var st SysProxyState
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("系统代理备份损坏，拒绝还原: %w", err)
	}
	switch runtime.GOOS {
	case "windows":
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
	case "darwin":
		if st.Service == "" {
			return fmt.Errorf("系统代理备份缺少网络服务名，拒绝还原")
		}
		state := "off"
		if st.Enabled {
			state = "on"
			if st.Server != "" {
				host, port, err := net.SplitHostPort(st.Server)
				if err != nil {
					return fmt.Errorf("备份中的代理地址不合法: %q", st.Server)
				}
				for _, kind := range []string{"-setwebproxy", "-setsecurewebproxy"} {
					if out, err := runSysCmd("networksetup", kind, st.Service, host, port); err != nil {
						return fmt.Errorf("networksetup %s: %v %s", kind, err, out)
					}
				}
			}
		}
		for _, kind := range []string{"-setwebproxystate", "-setsecurewebproxystate"} {
			if out, err := runSysCmd("networksetup", kind, st.Service, state); err != nil {
				return fmt.Errorf("networksetup %s: %v %s", kind, err, out)
			}
		}
	default:
		return fmt.Errorf("当前系统需手动还原代理")
	}
	// Consumed: a later Set must record fresh original state.
	os.Remove(backupPath)
	return nil
}

func readSystemProxy() (*SysProxyState, error) {
	switch runtime.GOOS {
	case "windows":
		out, _ := runSysCmd("reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`)
		st := &SysProxyState{}
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) >= 3 && f[0] == "ProxyEnable" {
				st.Enabled = strings.HasSuffix(f[2], "1")
			}
			if len(f) >= 3 && f[0] == "ProxyServer" {
				st.Server = f[2]
			}
		}
		return st, nil
	case "darwin":
		out, err := runSysCmd("networksetup", "-listallnetworkservices")
		if err != nil {
			return nil, err
		}
		svc := "Wi-Fi"
		for _, line := range strings.Split(string(out), "\n")[1:] {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "*") {
				svc = line
				break
			}
		}
		st := &SysProxyState{Service: svc}
		if out, err := runSysCmd("networksetup", "-getsecurewebproxy", svc); err == nil {
			var host, port string
			for _, line := range strings.Split(string(out), "\n") {
				k, v, _ := strings.Cut(line, ":")
				switch strings.TrimSpace(k) {
				case "Enabled":
					st.Enabled = strings.TrimSpace(v) == "Yes"
				case "Server":
					host = strings.TrimSpace(v)
				case "Port":
					port = strings.TrimSpace(v)
				}
			}
			if host != "" {
				st.Server = host + ":" + port
			}
		}
		return st, nil
	default:
		return &SysProxyState{}, nil
	}
}

func regSet(name, value string) error {
	out, err := runSysCmd("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		"/v", name, "/t", "REG_SZ", "/d", value, "/f")
	if err != nil {
		return fmt.Errorf("reg add %s: %v %s", name, err, out)
	}
	return nil
}

func regSetDWORD(name string, value int) error {
	out, err := runSysCmd("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		"/v", name, "/t", "REG_DWORD", "/d", fmt.Sprint(value), "/f")
	if err != nil {
		return fmt.Errorf("reg add %s: %v %s", name, err, out)
	}
	return nil
}
