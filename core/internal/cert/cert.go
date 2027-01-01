// Package cert generates the local root CA used for whitelist MITM.
// The CA is generated per-machine, never shipped, and its private key
// stays in the app data directory with 0600 permissions.
//
// Safety contract: an existing but damaged / expired / mismatched CA is
// an ERROR, never a silent regeneration (a new CA would not be trusted by
// the OS and the old trust entry would linger). Generation happens only
// when neither file exists. The root is restricted to cert signing for
// server authentication with pathlen 0; leaf cache is capped.
package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxLeafCache = 128

type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	dir     string
	mu      sync.Mutex
	leafs   map[string]*tls.Certificate
	order   []string
}

func (c *CA) CertPath() string { return filepath.Join(c.dir, "ca.crt") }
func (c *CA) KeyPath() string  { return filepath.Join(c.dir, "ca.key") }

// Certificate exposes the parsed root (nil for a zero CA).
func (c *CA) Certificate() *x509.Certificate {
	if c == nil {
		return nil
	}
	return c.cert
}

func loadCA(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("ca.crt 不是合法 PEM 证书")
	}
	kblock, _ := pem.Decode(keyPEM)
	if kblock == nil {
		return nil, nil, fmt.Errorf("ca.key 不是合法 PEM 私钥")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("ca.crt 解析失败: %w", err)
	}
	k, err := x509.ParseECPrivateKey(kblock.Bytes)
	if err != nil {
		// Also accept PKCS#8 EC keys.
		anyKey, err2 := x509.ParsePKCS8PrivateKey(kblock.Bytes)
		ecKey, ok := anyKey.(*ecdsa.PrivateKey)
		if err2 != nil || !ok {
			return nil, nil, fmt.Errorf("ca.key 解析失败: %w", err)
		}
		k = ecKey
	}
	now := time.Now()
	switch {
	case !c.IsCA || !c.BasicConstraintsValid:
		return nil, nil, fmt.Errorf("ca.crt 不是 CA 证书")
	case c.KeyUsage&x509.KeyUsageCertSign == 0:
		return nil, nil, fmt.Errorf("ca.crt 缺少 CertSign 用途")
	case now.Before(c.NotBefore):
		return nil, nil, fmt.Errorf("ca.crt 尚未生效（%s）", c.NotBefore.Format(time.RFC3339))
	case !now.Before(c.NotAfter):
		return nil, nil, fmt.Errorf("ca.crt 已过期（%s），请删除旧 CA 并重新安装信任", c.NotAfter.Format(time.RFC3339))
	case c.SerialNumber == nil || c.SerialNumber.Sign() <= 0:
		return nil, nil, fmt.Errorf("ca.crt 序列号不合法")
	}
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("ca.crt 公钥不是 ECDSA")
	}
	if !pub.Equal(&k.PublicKey) {
		return nil, nil, fmt.Errorf("ca.crt 与 ca.key 公私钥不配对，拒绝使用")
	}
	if err := c.CheckSignatureFrom(c); err != nil {
		return nil, nil, fmt.Errorf("ca.crt 自签名校验失败: %w", err)
	}
	return c, k, nil
}

// EnsureCA loads the CA from dir, generating it only on first run
// (neither file present). Any partial/damaged state is an error.
func EnsureCA(dir string) (*CA, error) {
	if dir == "" {
		return nil, fmt.Errorf("CA 目录为空")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ca := &CA{dir: dir, leafs: map[string]*tls.Certificate{}}
	certPEM, err1 := os.ReadFile(ca.CertPath())
	keyPEM, err2 := os.ReadFile(ca.KeyPath())
	certExists := err1 == nil
	keyExists := err2 == nil
	if err1 != nil && !os.IsNotExist(err1) {
		return nil, err1
	}
	if err2 != nil && !os.IsNotExist(err2) {
		return nil, err2
	}
	if certExists || keyExists {
		if !certExists || !keyExists {
			return nil, fmt.Errorf("CA 文件不完整（ca.crt 存在=%v, ca.key 存在=%v），拒绝静默重新生成；请人工处理 %s", certExists, keyExists, dir)
		}
		c, k, err := loadCA(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("现有 CA 不可用，拒绝静默重新生成: %w", err)
		}
		ca.cert, ca.key, ca.certPEM = c, k, certPEM
		return ca, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "WCD Local CA (WeChat Channels Downloader)", Organization: []string{"WCD"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(3, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		MaxPathLenZero:        true, // pathlen 0: may sign leaves, not sub-CAs
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	// O_EXCL: never overwrite CA material that appeared meanwhile.
	if err := writeNewFile(ca.KeyPath(), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeNewFile(ca.CertPath(), certPEM, 0o644); err != nil {
		os.Remove(ca.KeyPath())
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	ca.cert, ca.key, ca.certPEM = parsed, key, certPEM
	return ca, nil
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

func validLeafHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "*:/?#@[]_ \t\r\n\x00") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, l := range strings.Split(host, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
	}
	return strings.Contains(host, ".")
}

// LeafFor returns (and caches, capped) a per-host leaf signed by the CA.
func (c *CA) LeafFor(host string) (*tls.Certificate, error) {
	if c == nil || c.cert == nil || c.key == nil {
		return nil, fmt.Errorf("CA 未初始化")
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !validLeafHost(host) {
		return nil, fmt.Errorf("leaf 主机名不合法: %q", host)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if leaf, ok := c.leafs[host]; ok {
		if parsed, err := x509.ParseCertificate(leaf.Certificate[0]); err == nil &&
			time.Now().Add(24*time.Hour).Before(parsed.NotAfter) {
			return leaf, nil
		}
		delete(c.leafs, host)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	notAfter := time.Now().AddDate(0, 0, 90)
	if notAfter.After(c.cert.NotAfter) {
		notAfter = c.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key}
	if c.leafs == nil {
		c.leafs = map[string]*tls.Certificate{}
	}
	for len(c.leafs) >= maxLeafCache && len(c.order) > 0 {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.leafs, oldest)
	}
	c.leafs[host] = leaf
	c.order = append(c.order, host)
	return leaf, nil
}

// Remove deletes CA material from disk. OS trust-store removal is handled
// separately (RemoveTrust); this only removes files.
func (c *CA) Remove() error {
	var first error
	for _, p := range []string{c.CertPath(), c.KeyPath()} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && first == nil {
			first = fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return first
}
