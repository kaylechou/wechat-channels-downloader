package proxy

import "testing"

// M-05: reg query parsing keeps values containing spaces intact, tracks
// presence, and rejects malformed proxy values instead of guessing.
func TestParseRegQuery(t *testing.T) {
	out := "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n" +
		"    ProxyEnable    REG_DWORD    0x1\r\n" +
		"    ProxyServer    REG_SZ    http=proxy.example.com:8080; https=proxy.example.com:8443\r\n" +
		"    ProxyOverride    REG_SZ    <local>;*.example.com; 192.168.*\r\n" +
		"    User Agent    REG_SZ    Mozilla/5.0\r\n" +
		"    ProxyEnableExtra    REG_DWORD    0x0\r\n"
	st, err := parseRegQuery(out)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Enabled || !st.HasEnable || !st.HasServer || !st.HasOverride {
		t.Fatalf("presence/enabled wrong: %+v", st)
	}
	if st.Server != "http=proxy.example.com:8080; https=proxy.example.com:8443" {
		t.Fatalf("server truncated at space: %q", st.Server)
	}
	if st.Override != "<local>;*.example.com; 192.168.*" {
		t.Fatalf("override truncated at space: %q", st.Override)
	}

	// Absent values: present=false, not an error.
	st, err = parseRegQuery("HKEY_CURRENT_USER\\X\r\n    AutoConfigURL    REG_SZ    http://x\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if st.HasEnable || st.HasServer || st.HasOverride || st.Enabled {
		t.Fatalf("absent values misread: %+v", st)
	}

	// Present but empty server is distinct from absent.
	st, err = parseRegQuery("    ProxyServer    REG_SZ    \r\n    ProxyEnable    REG_DWORD    0x0\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if !st.HasServer || st.Server != "" || st.Enabled {
		t.Fatalf("empty-but-present misread: %+v", st)
	}

	for name, bad := range map[string]string{
		"enable-not-dword": "    ProxyEnable    REG_SZ    1\r\n",
		"enable-garbage":   "    ProxyEnable    REG_DWORD    yes\r\n",
		"server-not-sz":    "    ProxyServer    REG_BINARY    00FF\r\n",
		"duplicate":        "    ProxyEnable    REG_DWORD    0x1\r\n    ProxyEnable    REG_DWORD    0x0\r\n",
	} {
		if _, err := parseRegQuery(bad); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}

// M-05: macOS picks the service on the default route, not the first
// enabled one; disabled services are skipped; offline falls back.
func TestPickMacServiceActiveInterface(t *testing.T) {
	out := "An asterisk (*) denotes that a network service is disabled.\n" +
		"(1) Thunderbolt Ethernet\n" +
		"(Hardware Port: Thunderbolt Ethernet, Device: en1)\n" +
		"(2) Wi-Fi\n" +
		"(Hardware Port: Wi-Fi, Device: en0)\n" +
		"(*) Bluetooth PAN\n" +
		"(Hardware Port: Bluetooth PAN, Device: en3)\n"
	services := parseNetworkServiceOrder(out)
	if len(services) != 3 || services[0].Device != "en1" || !services[2].Disabled {
		t.Fatalf("service order parse wrong: %+v", services)
	}
	route := "   route to: default\n destination: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP>\n"
	iface, ok := parseDefaultRouteInterface(route)
	if !ok || iface != "en0" {
		t.Fatalf("route parse: %q %v", iface, ok)
	}
	svc, err := pickMacService(services, iface)
	if err != nil || svc != "Wi-Fi" {
		t.Fatalf("active service = %q, %v; want Wi-Fi", svc, err)
	}
	// Default route on a disabled service / unknown interface / offline:
	// fall back to first enabled.
	for _, iface := range []string{"en3", "en9", ""} {
		svc, err = pickMacService(services, iface)
		if err != nil || svc != "Thunderbolt Ethernet" {
			t.Fatalf("fallback iface=%q: %q %v", iface, svc, err)
		}
	}
	if _, err := pickMacService([]macService{{Name: "X", Disabled: true}}, ""); err == nil {
		t.Fatal("all-disabled must error")
	}
}

func TestParseMacProxy(t *testing.T) {
	enabled, server, err := parseMacProxy("Enabled: Yes\nServer: proxy.example.com\nPort: 8080\nAuthenticated Proxy Enabled: 0\n")
	if err != nil || !enabled || server != "proxy.example.com:8080" {
		t.Fatalf("got %v %q %v", enabled, server, err)
	}
	enabled, server, err = parseMacProxy("Enabled: No\nServer: \nPort: 0\n")
	if err != nil || enabled || server != "" {
		t.Fatalf("disabled empty: %v %q %v", enabled, server, err)
	}
	for _, bad := range []string{
		"Server: x\nPort: 8080\n",                   // no Enabled
		"Enabled: Maybe\nServer: x\nPort: 8080\n",   // bad Enabled
		"Enabled: Yes\nServer: x\nPort: notaport\n", // bad port
		"Enabled: Yes\nServer: x\nPort: 70000\n",    // port range
	} {
		if _, _, err := parseMacProxy(bad); err == nil {
			t.Errorf("must reject %q", bad)
		}
	}
}

func TestValidateProxyAddrPort(t *testing.T) {
	for _, bad := range []string{"127.0.0.1:abc", "127.0.0.1:0", "127.0.0.1:70000", "8.8.8.8:8080", "localhost:8080"} {
		if err := validateProxyAddr(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	if err := validateProxyAddr("127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	}
}
