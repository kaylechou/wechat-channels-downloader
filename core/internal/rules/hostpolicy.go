package rules

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// ForbiddenIP reports whether ip must never be dialed by the proxy,
// downloader or updater: loopback, private, link-local (incl. cloud
// metadata 169.254.169.254), multicast, unspecified, CGNAT, documentation,
// benchmarking and other non-global ranges. This is the SSRF floor; it is
// checked on the RESOLVED address and the validated IP itself is dialed,
// so DNS rebinding between check and dial cannot swap in a private IP.
func ForbiddenIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		ip.IsInterfaceLocalMulticast() {
		return true
	}
	// Go's IsPrivate covers RFC1918 + ULA; add ranges it does not.
	for _, cidr := range []string{
		"0.0.0.0/8",       // "this host"
		"100.64.0.0/10",   // CGNAT shared address space
		"192.0.0.0/24",    // IETF special registry (excl. some, block all)
		"192.0.2.0/24",    // TEST-NET-1
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"198.18.0.0/15",   // benchmarking
		"240.0.0.0/4",     // reserved (incl. broadcast)
		"255.255.255.255/32",
		"2001:db8::/32", // documentation
		"100::/64",      // discard-only
		"fec0::/10",     // deprecated site-local
	} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil && n.Contains(ip) {
			return true
		}
	}
	// IPv4-mapped / 6to4-ish forms: re-check the embedded IPv4.
	if v4 := ip.To4(); v4 != nil && !ip.Equal(v4) {
		return ForbiddenIP(v4)
	}
	return false
}

// SafeDialContext resolves addr, rejects any forbidden resolved IP, and
// dials a validated IP directly. Suitable as http.Transport.DialContext
// and for CONNECT tunnelling. TLS ServerName is unaffected: http.Transport
// derives it from the URL host, not the dialed IP.
func SafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("拨号地址不合法 %q: %w", addr, err)
	}
	if host == "" || port == "" {
		return nil, fmt.Errorf("拨号地址不完整 %q", addr)
	}
	// Strip IPv6 zone; zoned addresses are local by definition.
	if i := strings.Index(host, "%"); i >= 0 {
		return nil, fmt.Errorf("拒绝拨号带 zone 的地址 %q", host)
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if ip := net.ParseIP(host); ip != nil {
		if ForbiddenIP(ip) {
			return nil, fmt.Errorf("拒绝拨号非公网地址 %s", ip)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("域名无解析结果 %s", host)
	}
	for _, ip := range ips {
		if ForbiddenIP(ip) {
			return nil, fmt.Errorf("域名 %s 解析到非公网地址 %s，拒绝拨号", host, ip)
		}
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}
