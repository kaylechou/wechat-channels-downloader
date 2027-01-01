package update

// Update source selection: GitHub (authoritative) -> Enzonic mirror ->
// pluwen mirror. Mirrors only carry bytes; the manifest sha256 decides
// acceptance, so a stale or tampered mirror fails verification and the
// next source is tried instead of installing bad bytes.
//
// The concrete mirror base URLs are configuration, not constants: the
// Enzonic mirror keeps only the latest release and the pluwen share is
// uploaded manually, so their paths are set at release time (settings /
// build config) and must never be guessed in code. Empty = source skipped.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wcd/internal/safehttp"
)

// MirrorConfig holds the ordered download bases for release assets.
type MirrorConfig struct {
	// GitHubRepo is "owner/repo"; asset URLs come from the Releases API.
	GitHubRepo string
	// EnzonicBase is the mirror directory URL (no trailing slash needed),
	// e.g. https://<mirror>/wcd/latest . Empty disables the source.
	EnzonicBase string
	// PluwenBase is the file.pluwen.com share directory URL. Empty disables.
	PluwenBase string
}

// AssetURLs returns candidate URLs for one asset name in preference order:
// the GitHub release URL (if known) first, then Enzonic, then pluwen.
func (c MirrorConfig) AssetURLs(assetName, githubURL string) []string {
	var urls []string
	if githubURL != "" {
		urls = append(urls, githubURL)
	}
	for _, base := range []string{c.EnzonicBase, c.PluwenBase} {
		base = strings.TrimRight(strings.TrimSpace(base), "/")
		if base == "" || validateHTTPSURL(base) != nil {
			continue // unconfigured or non-https/private mirror: skipped
		}
		urls = append(urls, base+"/"+url.PathEscape(assetName))
	}
	return urls
}

// DownloadVerified tries each URL in order, streaming to dest+".part" with
// a hard size cap, and only renames into place after the sha256 matches
// wantSHA256 (from the manifest / lockfile, never from the same origin as
// the bytes). A hash mismatch or oversize from one source falls through to
// the next; if every source fails, dest is left untouched.
func DownloadVerified(ctx context.Context, urls []string, dest, wantSHA256 string, maxBytes int64) error {
	if len(urls) == 0 {
		return fmt.Errorf("没有可用下载源")
	}
	if !IsSHA256Hex(wantSHA256) {
		return fmt.Errorf("sha256 未钉住，拒绝下载执行类组件")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if maxBytes > HardMaxBytes {
		maxBytes = HardMaxBytes
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	var errs []string
	for _, u := range urls {
		if err := downloadOne(ctx, u, dest, wantSHA256, maxBytes); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		return nil
	}
	return fmt.Errorf("全部下载源失败: %s", strings.Join(errs, "; "))
}

// transportOverride lets tests in this package inject an httptest
// transport (self-signed loopback server). It is nil in production,
// where safeTransport is always used; the redirect/URL policy below
// applies either way, so injecting a transport is not a policy bypass.
var transportOverride http.RoundTripper

// safeTransport is the production transport for every update download:
// SafeDialContext rejects loopback/private/link-local resolved IPs and
// dials the validated IP (no DNS-rebinding window), Proxy is nil so
// environment proxies cannot reroute component bytes.
func safeTransport() *http.Transport {
	return safehttp.NewTransport(safehttp.Options{
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          4, MaxConnsPerHost: 4,
	})
}

// newSafeClient builds the only client shape update traffic may use:
// safe transport (or the test override), a hard timeout, and a redirect
// policy refusing non-https and loopback/private targets. Hostnames
// that resolve to forbidden IPs are refused at dial time by
// SafeDialContext; the redirect check additionally refuses literal
// forbidden IPs and local names up front.
func newSafeClient(timeout time.Duration) *http.Client {
	if transportOverride != nil {
		// Test-only injected transport; redirect policy still applies.
		return &http.Client{
			Transport:     transportOverride,
			Timeout:       timeout,
			CheckRedirect: safehttp.HTTPSRedirectPolicy,
		}
	}
	// Pooled per timeout shape: repeated checks/downloads reuse one
	// transport instead of rebuilding (and leaking) one per call.
	return safehttp.SharedClient(fmt.Sprintf("update-%s", timeout), safehttp.Options{
		Timeout: timeout, HTTPSOnlyRedirects: true,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          4, MaxConnsPerHost: 4,
	})
}

// validateHTTPSURL requires an https URL with a public host: no
// credentials, no loopback/private/link-local IP literal, no local
// hostname. DNS names are additionally checked on the resolved IP by
// SafeDialContext at dial time.
func validateHTTPSURL(raw string) error {
	return safehttp.ValidateHTTPSURL(raw)
}

func downloadOne(ctx context.Context, rawURL, dest, wantSHA256 string, maxBytes int64) error {
	if err := validateHTTPSURL(rawURL); err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := newSafeClient(10 * time.Minute).Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", rawURL, resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("%s: 文件超过大小上限 %d", rawURL, maxBytes)
	}
	part := dest + ".part"
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	// Read at most maxBytes+1 so an endless/oversize body is cut off.
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBytes+1))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		os.Remove(part)
		if copyErr != nil {
			return fmt.Errorf("%s: %w", rawURL, copyErr)
		}
		return closeErr
	}
	if n > maxBytes {
		os.Remove(part)
		return fmt.Errorf("%s: 文件超过大小上限 %d", rawURL, maxBytes)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA256) {
		os.Remove(part)
		return fmt.Errorf("%s: sha256 不一致（期望 %s…，实际 %s…），拒绝", rawURL, wantSHA256[:12], got[:12])
	}
	// Verified. Atomic rename into place; nothing unverified is ever
	// executed or extracted before this point.
	if err := os.Rename(part, dest); err != nil {
		os.Remove(part)
		return err
	}
	return nil
}
