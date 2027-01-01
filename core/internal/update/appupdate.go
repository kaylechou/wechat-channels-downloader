package update

// App self-update: pick the platform installer asset from a GitHub
// release, download it fast and resumably, verify it against
// SHA256SUMS.txt, and launch the installer for the user.
//
// Download acceleration (aria2-style, bounded):
//   - Range multi-connection segmented download: up to 8 connections,
//     2 MiB chunks, workers pull the next chunk from a shared queue
//     (dynamic scheduling / work stealing — a slow connection simply
//     takes fewer chunks, it never owns a fixed partition).
//   - Resume: "<asset>.part" plus a JSON state file record which
//     chunks are complete; cancel/failure keeps both, the next call
//     (any mirror) fetches only the missing chunks.
//   - A chunk attempt that stalls (no bytes for appStallTimeout) is
//     cancelled and retried on the next mirror, so one slow/dead
//     connection cannot drag the tail.
//   - Mirrors are tried in order per chunk; only missing chunks are
//     fetched from a fallback mirror. If the final sha256 does not
//     match, the poisoned bytes are deleted and the whole download is
//     retried without the first source (same semantics as
//     DownloadVerified), so a tampered/stale primary mirror falls
//     through to the next source instead of installing bad bytes.
//   - Servers that ignore Range (200 instead of 206) fall back to a
//     single connection; the sequentially written prefix is still
//     recorded chunk-wise so a later Range-capable mirror can resume.
//
// Every request goes through the same safety floor as component
// downloads: safehttp transport (SafeDialContext SSRF check on the
// resolved IP, Proxy nil), https-only redirect policy, and
// validateHTTPSURL on every candidate URL before it is used. The only
// difference from newSafeClient is the per-host connection cap (8, to
// match the segment workers) and no whole-request timeout (a large
// installer on a slow link must not be killed mid-transfer; stalls
// are bounded per chunk instead, and the caller's ctx cancels all).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wcd/internal/safehttp"
)

// AppUpdateMaxBytes caps an app installer/portable download. Release
// assets are far below this; the cap exists so a hostile or broken
// mirror cannot fill the disk.
const AppUpdateMaxBytes = 512 << 20 // 512 MiB

// Download tuning. Vars (not consts) so tests can shrink them;
// production code never reassigns them.
var (
	appUpdateMaxBytes = int64(AppUpdateMaxBytes)
	appChunkSize      = int64(2 << 20) // 2 MiB per chunk
	appMaxConns       = 8              // segment workers / connections
	appStallTimeout   = 30 * time.Second
	appChunkAttempts  = 6 // per chunk, across mirrors, before giving up
)

// validAppAssetName reports whether name is a single safe file name
// (no separators, drive, traversal or control characters) with an
// installer/archive extension. Asset names come from the Releases API
// and become a path under the download directory, so anything else is
// rejected before it can reach the filesystem.
func validAppAssetName(name string) bool {
	if name == "" || len(name) > 255 || name != path.Base(name) ||
		strings.ContainsAny(name, `/\:*?"<>|`) || strings.HasPrefix(name, ".") {
		return false
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	lower := strings.ToLower(name)
	for _, ext := range []string{".exe", ".zip", ".dmg", ".pkg", ".appimage", ".tar.gz", ".tgz"} {
		if strings.HasSuffix(lower, ext) {
			return len(name) > len(ext)
		}
	}
	return false
}

// archTokens maps a GOARCH to the tokens release asset names use for
// it, and to tokens that mean a different arch (and must be skipped).
func archMatch(name, goarch string) (match, mismatch bool) {
	lower := strings.ToLower(name)
	groups := map[string][]string{
		"amd64": {"amd64", "x86_64", "x64"},
		"arm64": {"arm64", "aarch64"},
		"386":   {"386", "i686", "x86"},
		"arm":   {"armv7", "armhf"},
	}
	for arch, tokens := range groups {
		for _, tok := range tokens {
			if !strings.Contains(lower, tok) {
				continue
			}
			// "x86" inside "x86_64" is amd64, handled by the amd64
			// tokens above; do not also count it as 386.
			if tok == "x86" && strings.Contains(lower, "x86_64") {
				continue
			}
			if arch == goarch {
				match = true
			} else {
				mismatch = true
			}
		}
	}
	if strings.Contains(lower, "universal") {
		match = true
	}
	return match, mismatch
}

// PickAppAsset selects the downloadable app asset for goos/goarch from
// a release: Windows gets the NSIS installer (WCD-Setup-*.exe — the
// portable zip is not an update path), darwin a macOS zip/dmg, linux a
// linux archive/AppImage. ok=false means the release carries no asset
// for this platform; callers must say so honestly instead of offering
// a download that cannot work. Names failing the path-traversal /
// extension check and non-https URLs are never selected.
func PickAppAsset(rel *Release, goos, goarch string) (name, url string, ok bool) {
	if rel == nil || len(rel.Assets) == 0 {
		return "", "", false
	}
	names := make([]string, 0, len(rel.Assets))
	for n := range rel.Assets {
		names = append(names, n)
	}
	sort.Strings(names) // deterministic pick

	bestScore := -1
	for _, n := range names {
		u := rel.Assets[n]
		if !validAppAssetName(n) || validateHTTPSURL(u) != nil {
			continue
		}
		lower := strings.ToLower(n)
		match, mismatch := archMatch(n, goarch)
		if mismatch && !match {
			continue // built for a different CPU
		}
		score := -1
		switch goos {
		case "windows":
			if strings.HasPrefix(lower, "wcd-setup-") && strings.HasSuffix(lower, ".exe") {
				score = 100
			} else if strings.Contains(lower, "setup") && strings.HasSuffix(lower, ".exe") {
				score = 80
			} else if strings.HasSuffix(lower, ".exe") {
				score = 40
			}
		case "darwin":
			isMac := strings.Contains(lower, "macos") || strings.Contains(lower, "darwin") ||
				strings.Contains(lower, "-mac") || strings.Contains(lower, "_mac")
			switch {
			case isMac && strings.HasSuffix(lower, ".zip"):
				score = 100
			case isMac && (strings.HasSuffix(lower, ".dmg") || strings.HasSuffix(lower, ".pkg")):
				score = 90
			case strings.HasSuffix(lower, ".dmg") || strings.HasSuffix(lower, ".pkg"):
				score = 50
			}
		case "linux":
			isLinux := strings.Contains(lower, "linux")
			switch {
			case isLinux && strings.HasSuffix(lower, ".appimage"):
				score = 100
			case isLinux && (strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".zip")):
				score = 90
			case strings.HasSuffix(lower, ".appimage"):
				score = 50
			}
		default:
			return "", "", false
		}
		if score < 0 {
			continue
		}
		if match {
			score += 10 // exact-arch beats arch-less/universal naming
		}
		if score > bestScore {
			bestScore, name, url = score, n, u
		}
	}
	if bestScore < 0 {
		return "", "", false
	}
	return name, url, true
}

// ParseSHA256Sums parses SHA256SUMS.txt content ("<hash>  <name>" per
// line, the sha256sum format; a "*" binary-mode prefix on the name and
// a leading directory are tolerated) into name -> lowercase hash.
// Malformed lines are skipped; a name listed twice with different
// hashes is an error (ambiguous trust anchor).
func ParseSHA256Sums(data []byte) (map[string]string, error) {
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || !IsSHA256Hex(fields[0]) {
			continue
		}
		name := path.Base(strings.TrimPrefix(fields[1], "*"))
		if !validAppAssetName(name) && name != "components-manifest.json" &&
			name != "SHA256SUMS.txt" {
			continue
		}
		hash := strings.ToLower(fields[0])
		if prev, dup := out[name]; dup && prev != hash {
			return nil, fmt.Errorf("SHA256SUMS 中 %s 有两个不同的哈希，拒绝", name)
		}
		out[name] = hash
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("SHA256SUMS 里没有可解析的条目")
	}
	return out, nil
}

// FetchSHA256Sums downloads and parses a release's SHA256SUMS.txt so
// the API layer can pin DownloadAppUpdate's wantSHA256. Note the trust
// boundary: fetch this from the authoritative source (GitHub release),
// not from the same mirror that serves the installer bytes, or the
// check proves nothing against a tampered mirror.
func FetchSHA256Sums(ctx context.Context, rawURL string) (map[string]string, error) {
	if err := validateHTTPSURL(rawURL); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := newSafeClient(60 * time.Second).Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取 SHA256SUMS 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("拉取 SHA256SUMS 失败: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, fmt.Errorf("SHA256SUMS 超过大小上限")
	}
	return ParseSHA256Sums(data)
}

// newAppDownloadClient is the segmented-download client: identical
// safety floor to newSafeClient (SafeDialContext, Proxy nil, https-only
// redirects, test transport override honoured) with an 8-connection
// per-host pool and no whole-request timeout.
func newAppDownloadClient() *http.Client {
	if transportOverride != nil {
		return &http.Client{
			Transport:     transportOverride,
			CheckRedirect: safehttp.HTTPSRedirectPolicy,
		}
	}
	return safehttp.SharedClient("app-update-download", safehttp.Options{
		HTTPSOnlyRedirects:    true,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          16, MaxIdleConnsPerHost: 8, MaxConnsPerHost: 8,
		DisableCompression: true, // byte ranges must mean file bytes
	})
}

// appDownloadState is the on-disk resume record next to the .part file.
type appDownloadState struct {
	AssetName string `json:"asset_name"`
	Total     int64  `json:"total"`
	ChunkSize int64  `json:"chunk_size"`
	SHA256    string `json:"sha256,omitempty"` // wantSHA256 the chunks belong to
	ETag      string `json:"etag,omitempty"`   // validator when no hash is pinned
	Done      []bool `json:"done"`
}

func (s *appDownloadState) chunkRange(i int) (start, end int64) {
	start = int64(i) * s.ChunkSize
	end = start + s.ChunkSize - 1
	if end >= s.Total {
		end = s.Total - 1
	}
	return start, end
}

func (s *appDownloadState) doneBytes() int64 {
	var n int64
	for i, d := range s.Done {
		if d {
			start, end := s.chunkRange(i)
			n += end - start + 1
		}
	}
	return n
}

func (s *appDownloadState) complete() bool {
	for _, d := range s.Done {
		if !d {
			return false
		}
	}
	return len(s.Done) > 0
}

func saveAppState(statePath string, s *appDownloadState) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath)
}

func loadAppState(statePath string) *appDownloadState {
	data, err := os.ReadFile(statePath)
	if err != nil || len(data) > 4<<20 {
		return nil
	}
	var s appDownloadState
	if json.Unmarshal(data, &s) != nil || s.Total <= 0 || s.ChunkSize <= 0 ||
		len(s.Done) != int((s.Total+s.ChunkSize-1)/s.ChunkSize) {
		return nil
	}
	return &s
}

// errHashMismatch marks poisoned bytes: the .part is deleted and the
// caller retries without the first source. Any other error keeps the
// .part/state for resume.
type errHashMismatch struct{ want, got string }

func (e *errHashMismatch) Error() string {
	return fmt.Sprintf("sha256 不一致（期望 %s…，实际 %s…），已删除毒包", e.want[:12], e.got[:12])
}

// DownloadAppUpdate downloads assetName from urls (preference order:
// GitHub, then mirrors) into destDir and returns the final path.
//
// wantSHA256, when non-empty, must match or the download is deleted
// and an error returned; pass the hash from FetchSHA256Sums fetched
// from the authoritative source. progress (may be nil) receives
// (done, total) byte counts, monotonically increasing, including bytes
// resumed from a previous call; total is 0 while still unknown
// (single-connection server without Content-Length). progress is
// called from worker goroutines, serialised, never concurrently.
//
// Cancelling ctx (or any failure other than a hash mismatch /
// oversize) keeps "<asset>.part" + state in destDir so the next call
// resumes with only the missing chunks, from whichever mirror works.
func DownloadAppUpdate(ctx context.Context, urls []string, destDir, assetName, wantSHA256 string,
	progress func(done, total int64)) (string, error) {
	if !validAppAssetName(assetName) {
		return "", fmt.Errorf("资产名不合法: %q", assetName)
	}
	wantSHA256 = strings.ToLower(strings.TrimSpace(wantSHA256))
	if wantSHA256 != "" && !IsSHA256Hex(wantSHA256) {
		return "", fmt.Errorf("sha256 不合法，拒绝下载")
	}
	// Filter to usable https URLs, preserving order, de-duplicated.
	seen := map[string]bool{}
	var clean []string
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] || validateHTTPSURL(u) != nil {
			continue
		}
		seen[u] = true
		clean = append(clean, u)
	}
	if len(clean) == 0 {
		return "", fmt.Errorf("没有可用下载源（需要公网 https 地址）")
	}
	if len(clean) > 8 {
		clean = clean[:8]
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(destDir, assetName)

	// Already downloaded (asset names carry the version): verify and
	// return without touching the network.
	if fi, err := os.Stat(dest); err == nil && fi.Mode().IsRegular() &&
		fi.Size() > 0 && fi.Size() <= appUpdateMaxBytes {
		if wantSHA256 == "" {
			if progress != nil {
				progress(fi.Size(), fi.Size())
			}
			return dest, nil
		}
		if got, err := hashFile(dest); err == nil && got == wantSHA256 {
			if progress != nil {
				progress(fi.Size(), fi.Size())
			}
			return dest, nil
		}
		// Stale/corrupt file under the same name: re-download over it.
	}

	// Source-by-source on hash mismatch: drop the first source and
	// retry fresh with the rest, mirroring DownloadVerified.
	var lastErr error
	for len(clean) > 0 {
		path, err := downloadAppOnce(ctx, clean, destDir, assetName, wantSHA256, progress)
		if err == nil {
			return path, nil
		}
		lastErr = err
		var hm *errHashMismatch
		if !isHashMismatch(err, &hm) || ctx.Err() != nil {
			return "", err
		}
		clean = clean[1:]
	}
	return "", lastErr
}

func isHashMismatch(err error, target **errHashMismatch) bool {
	for err != nil {
		if hm, ok := err.(*errHashMismatch); ok {
			*target = hm
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type appProbe struct {
	url     string
	total   int64 // -1 when the server did not say
	rangeOK bool
	etag    string
	err     error
}

// probeAppURL asks for byte 0 only: 206 + Content-Range proves Range
// support and the total size; 200 means Range is ignored (body closed
// unread, single-connection fallback).
func probeAppURL(ctx context.Context, client *http.Client, rawURL string) appProbe {
	p := appProbe{url: rawURL, total: -1}
	reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		p.err = err
		return p
	}
	req.Header.Set("Range", "bytes=0-0")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		p.err = fmt.Errorf("%s: %w", rawURL, err)
		return p
	}
	defer resp.Body.Close()
	p.etag = resp.Header.Get("ETag")
	switch resp.StatusCode {
	case http.StatusPartialContent:
		_, _, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
		if !ok || total <= 0 {
			p.err = fmt.Errorf("%s: Content-Range 不合法", rawURL)
			return p
		}
		p.total, p.rangeOK = total, true
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	case http.StatusOK:
		p.total = resp.ContentLength // may be -1
	default:
		p.err = fmt.Errorf("%s: HTTP %d", rawURL, resp.StatusCode)
	}
	return p
}

// parseContentRange parses "bytes <start>-<end>/<total>".
func parseContentRange(v string) (start, end, total int64, ok bool) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "bytes ") {
		return 0, 0, 0, false
	}
	rng, tot, found := strings.Cut(strings.TrimPrefix(v, "bytes "), "/")
	if !found {
		return 0, 0, 0, false
	}
	s, e, found := strings.Cut(rng, "-")
	if !found {
		return 0, 0, 0, false
	}
	var err error
	if start, err = strconv.ParseInt(s, 10, 64); err != nil {
		return 0, 0, 0, false
	}
	if end, err = strconv.ParseInt(e, 10, 64); err != nil {
		return 0, 0, 0, false
	}
	if total, err = strconv.ParseInt(tot, 10, 64); err != nil {
		return 0, 0, 0, false
	}
	return start, end, total, start >= 0 && end >= start && total > end
}

func downloadAppOnce(ctx context.Context, urls []string, destDir, assetName, wantSHA256 string,
	progress func(done, total int64)) (string, error) {
	client := newAppDownloadClient()
	probes := make([]appProbe, len(urls))
	var probeErrs []string
	for i, u := range urls {
		probes[i] = probeAppURL(ctx, client, u)
		if probes[i].err != nil {
			probeErrs = append(probeErrs, probes[i].err.Error())
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	// Prefer the first Range-capable source; fall back to the first
	// reachable single-connection source. Chunk retries still walk
	// urls in original order.
	usable := func(p appProbe) bool {
		return p.err == nil && p.total != 0 && p.total <= appUpdateMaxBytes
	}
	primary := -1
	for i, p := range probes {
		if usable(p) && p.rangeOK {
			primary = i
			break
		}
	}
	rangeMode := primary >= 0
	if !rangeMode {
		for i, p := range probes {
			if usable(p) {
				primary = i
				break
			}
		}
	}
	if primary < 0 {
		for _, p := range probes {
			if p.err == nil && p.total > appUpdateMaxBytes {
				return "", fmt.Errorf("文件超过大小上限 %d 字节", appUpdateMaxBytes)
			}
		}
		return "", fmt.Errorf("全部下载源不可用: %s", strings.Join(probeErrs, "; "))
	}
	total := probes[primary].total

	dest := filepath.Join(destDir, assetName)
	part := dest + ".part"
	statePath := part + ".json"

	// Resume state is only trusted when it describes this asset, this
	// size and (when pinned) this hash. Without a pinned hash, an
	// ETag change also invalidates it. Anything else starts fresh.
	state := loadAppState(statePath)
	if state != nil {
		keep := state.AssetName == assetName && total > 0 && state.Total == total &&
			state.ChunkSize == appChunkSize &&
			(wantSHA256 == "" || state.SHA256 == "" || state.SHA256 == wantSHA256)
		if keep && wantSHA256 == "" && state.ETag != "" && probes[primary].etag != "" &&
			state.ETag != probes[primary].etag {
			keep = false
		}
		if !keep {
			state = nil
		}
	}
	if state != nil {
		if fi, err := os.Stat(part); err != nil || fi.Size() != state.Total {
			state = nil // .part missing/truncated: chunks cannot be trusted
		}
	}
	if state == nil {
		os.Remove(part)
		os.Remove(statePath)
		if total > 0 {
			state = &appDownloadState{
				AssetName: assetName, Total: total, ChunkSize: appChunkSize,
				SHA256: wantSHA256, ETag: probes[primary].etag,
				Done: make([]bool, int((total+appChunkSize-1)/appChunkSize)),
			}
		}
	} else if state.SHA256 == "" {
		state.SHA256 = wantSHA256
	}

	// Ordered source list for chunk attempts: primary first, then the
	// rest in caller order (skipping sources that failed the probe).
	ordered := []string{urls[primary]}
	for i, u := range urls {
		if i != primary && probes[i].err == nil {
			ordered = append(ordered, u)
		}
	}

	d := &appDownloader{
		ctx: ctx, client: client, urls: ordered, etags: map[string]string{},
		part: part, statePath: statePath, state: state, progress: progress,
	}
	for _, p := range probes {
		if p.etag != "" {
			d.etags[p.url] = p.etag
		}
	}

	var err error
	if rangeMode {
		err = d.downloadSegmented()
	} else {
		err = d.downloadSingle(total)
	}
	if err != nil {
		return "", err
	}

	// Complete: verify before the file may be launched.
	if wantSHA256 != "" {
		got, herr := hashFile(part)
		if herr != nil {
			return "", herr
		}
		if got != wantSHA256 {
			os.Remove(part)
			os.Remove(statePath)
			return "", &errHashMismatch{want: wantSHA256, got: got}
		}
	}
	if err := os.Rename(part, dest); err != nil {
		return "", err
	}
	os.Remove(statePath)
	if progress != nil {
		if fi, err := os.Stat(dest); err == nil {
			progress(fi.Size(), fi.Size())
		}
	}
	return dest, nil
}

type appDownloader struct {
	ctx       context.Context
	client    *http.Client
	urls      []string // primary first, then fallbacks in order
	etags     map[string]string
	part      string
	statePath string
	state     *appDownloadState // nil only in single mode with unknown total
	progress  func(done, total int64)

	mu         sync.Mutex // guards state + state file
	progressMu sync.Mutex // serialises progress callbacks
	doneAtomic atomic.Int64

	// Mirror health: a source that keeps failing (died mid-download,
	// stalling) is cooled down so later chunks go straight to a
	// working mirror instead of each paying its stall timeout first.
	healthMu sync.Mutex
	failures map[string]int
	lastFail map[string]time.Time
}

const (
	appMirrorFailThreshold = 3
	appMirrorCooldown      = 60 * time.Second
)

func (d *appDownloader) pickURL(attempt int) string {
	d.healthMu.Lock()
	defer d.healthMu.Unlock()
	for i := 0; i < len(d.urls); i++ {
		u := d.urls[(attempt+i)%len(d.urls)]
		if d.failures[u] >= appMirrorFailThreshold &&
			time.Since(d.lastFail[u]) < appMirrorCooldown {
			continue
		}
		return u
	}
	return d.urls[attempt%len(d.urls)] // all cooled down: try anyway
}

func (d *appDownloader) recordResult(rawURL string, ok bool) {
	d.healthMu.Lock()
	defer d.healthMu.Unlock()
	if d.failures == nil {
		d.failures = map[string]int{}
		d.lastFail = map[string]time.Time{}
	}
	if ok {
		d.failures[rawURL] = 0
	} else {
		d.failures[rawURL]++
		d.lastFail[rawURL] = time.Now()
	}
}

func (d *appDownloader) report(done, total int64) {
	if d.progress == nil {
		return
	}
	d.progressMu.Lock()
	d.progress(done, total)
	d.progressMu.Unlock()
}

func (d *appDownloader) reportState() {
	if d.state == nil {
		return
	}
	d.report(d.doneAtomic.Load(), d.state.Total)
}

// markDone records a chunk as complete. The chunk bytes are synced to
// disk before the state file claims them, so a crash cannot leave
// state pointing at unwritten bytes.
func (d *appDownloader) markDone(f *os.File, idx int) error {
	if err := f.Sync(); err != nil {
		return err
	}
	d.mu.Lock()
	if !d.state.Done[idx] {
		d.state.Done[idx] = true
		start, end := d.state.chunkRange(idx)
		d.doneAtomic.Add(end - start + 1)
	}
	err := saveAppState(d.statePath, d.state)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	d.reportState()
	return nil
}

func (d *appDownloader) downloadSegmented() error {
	f, err := os.OpenFile(d.part, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return err
	} else if fi.Size() != d.state.Total {
		// Pre-size (sparse) so workers can WriteAt any chunk offset.
		if err := f.Truncate(d.state.Total); err != nil {
			return err
		}
	}
	d.doneAtomic.Store(d.state.doneBytes())
	d.reportState() // resumed bytes count immediately
	if d.state.complete() {
		return nil
	}
	if err := saveAppState(d.statePath, d.state); err != nil {
		return err
	}

	// Snapshot missing chunks before workers start mutating Done.
	var missing []int
	for i, done := range d.state.Done {
		if !done {
			missing = append(missing, i)
		}
	}
	ctx, cancel := context.WithCancel(d.ctx)
	defer cancel()
	jobs := make(chan int)
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	workers := appMaxConns
	if workers < 1 {
		workers = 1
	}
	if n := len(d.state.Done); workers > n {
		workers = n
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if err := d.fetchChunk(ctx, f, idx); err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
					cancel() // stop siblings; state keeps finished chunks
					return
				}
			}
		}()
	}
feed:
	for _, i := range missing {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if err := d.ctx.Err(); err != nil {
		return err // caller cancelled: .part/state stay for resume
	}
	if firstErr != nil {
		return firstErr
	}
	if !d.state.complete() {
		return fmt.Errorf("下载未完成，可重试续传")
	}
	return f.Sync()
}

// fetchChunk downloads one chunk, walking the mirror list on failure
// (stall, HTTP error, wrong Content-Range/total) with backoff.
func (d *appDownloader) fetchChunk(ctx context.Context, f *os.File, idx int) error {
	start, end := d.state.chunkRange(idx)
	var lastErr error
	for attempt := 0; attempt < appChunkAttempts; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt) * 200 * time.Millisecond
			if backoff > 2*time.Second {
				backoff = 2 * time.Second
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
		}
		rawURL := d.pickURL(attempt)
		data, err := d.fetchRange(ctx, rawURL, start, end)
		d.recordResult(rawURL, err == nil)
		if err == nil {
			if _, err := f.WriteAt(data, start); err != nil {
				return err
			}
			return d.markDone(f, idx)
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return fmt.Errorf("分片 %d 下载失败（已试 %d 次）: %w", idx, appChunkAttempts, lastErr)
}

func (d *appDownloader) fetchRange(ctx context.Context, rawURL string, start, end int64) ([]byte, error) {
	attemptCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	req.Header.Set("Accept-Encoding", "identity")
	if etag := d.etags[rawURL]; etag != "" {
		req.Header.Set("If-Range", etag)
	}
	// Stall watchdog: headers are bounded by ResponseHeaderTimeout;
	// the body must keep producing bytes.
	stall := time.AfterFunc(appStallTimeout, cancel)
	defer stall.Stop()
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		// 200 = Range ignored or If-Range validator changed: these
		// bytes are not the requested slice, never write them.
		return nil, fmt.Errorf("%s: 期望 206，实际 HTTP %d", rawURL, resp.StatusCode)
	}
	cs, ce, ct, ok := parseContentRange(resp.Header.Get("Content-Range"))
	if !ok || cs != start || ce != end || ct != d.state.Total {
		return nil, fmt.Errorf("%s: Content-Range 与请求不符（%q）",
			rawURL, resp.Header.Get("Content-Range"))
	}
	want := end - start + 1
	if resp.ContentLength >= 0 && resp.ContentLength != want {
		return nil, fmt.Errorf("%s: 分片长度不符", rawURL)
	}
	buf := make([]byte, 0, want)
	tmp := make([]byte, 64<<10)
	for int64(len(buf)) < want {
		n, rerr := resp.Body.Read(tmp)
		if n > 0 {
			stall.Reset(appStallTimeout)
			buf = append(buf, tmp[:n]...)
		}
		if rerr != nil {
			if rerr == io.EOF && int64(len(buf)) == want {
				break
			}
			return nil, fmt.Errorf("%s: %w", rawURL, rerr)
		}
	}
	if int64(len(buf)) != want {
		return nil, fmt.Errorf("%s: 分片短读 %d/%d", rawURL, len(buf), want)
	}
	return buf, nil
}

// downloadSingle is the no-Range fallback: one connection, sequential
// write. When the total is known the written prefix is recorded
// chunk-wise, so a later call against a Range-capable mirror resumes
// instead of restarting. On failure the next mirror is tried in order.
func (d *appDownloader) downloadSingle(total int64) error {
	var lastErr error
	for _, rawURL := range d.urls {
		if err := d.ctx.Err(); err != nil {
			return err
		}
		err := d.streamSingle(rawURL, total)
		if err == nil {
			return nil
		}
		lastErr = err
		if d.ctx.Err() != nil {
			return d.ctx.Err()
		}
		var hm *errHashMismatch
		if isHashMismatch(err, &hm) {
			return err
		}
	}
	return lastErr
}

func (d *appDownloader) streamSingle(rawURL string, total int64) error {
	ctx, cancel := context.WithCancel(d.ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept-Encoding", "identity")
	stall := time.AfterFunc(appStallTimeout, cancel)
	defer stall.Stop()
	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", rawURL, resp.StatusCode)
	}
	if resp.ContentLength > appUpdateMaxBytes {
		os.Remove(d.part)
		os.Remove(d.statePath)
		return fmt.Errorf("%s: 文件超过大小上限 %d 字节", rawURL, appUpdateMaxBytes)
	}
	// A mirror whose size disagrees with the probed total is serving
	// something else; refuse rather than mix bytes.
	if total > 0 && resp.ContentLength > 0 && resp.ContentLength != total {
		return fmt.Errorf("%s: 文件大小与探测不一致", rawURL)
	}

	f, err := os.OpenFile(d.part, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if total > 0 {
		if err := f.Truncate(total); err != nil {
			return err
		}
	} else if err := f.Truncate(0); err != nil {
		return err
	}
	// Sequential rewrite: previously recorded chunks are overwritten
	// with this source's bytes, so reset the record and re-mark the
	// prefix as it lands.
	if d.state != nil {
		d.mu.Lock()
		for i := range d.state.Done {
			d.state.Done[i] = false
		}
		d.mu.Unlock()
		d.doneAtomic.Store(0)
		saveAppState(d.statePath, d.state)
	}
	d.report(0, total)

	var written int64
	nextChunk := 0
	buf := make([]byte, 64<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			stall.Reset(appStallTimeout)
			if written+int64(n) > appUpdateMaxBytes {
				os.Remove(d.part)
				os.Remove(d.statePath)
				return fmt.Errorf("%s: 文件超过大小上限 %d 字节", rawURL, appUpdateMaxBytes)
			}
			if _, err := f.WriteAt(buf[:n], written); err != nil {
				return err
			}
			written += int64(n)
			if d.state != nil {
				// Mark every chunk the prefix now fully covers.
				for nextChunk < len(d.state.Done) {
					_, ce := d.state.chunkRange(nextChunk)
					if written <= ce {
						break
					}
					if err := d.markDone(f, nextChunk); err != nil {
						return err
					}
					nextChunk++
				}
			} else {
				d.report(written, 0)
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			if d.ctx.Err() != nil {
				return d.ctx.Err()
			}
			return fmt.Errorf("%s: %w", rawURL, rerr)
		}
	}
	if total > 0 && written != total {
		return fmt.Errorf("%s: 下载不完整 %d/%d，可重试续传", rawURL, written, total)
	}
	if written == 0 {
		return fmt.Errorf("%s: 空文件", rawURL)
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if d.state != nil && !d.state.complete() {
		// Last chunk ends exactly at total; the loop above marks it
		// when written passes its end, which full download does.
		return fmt.Errorf("下载未完成，可重试续传")
	}
	d.report(written, written)
	return nil
}

// launchCommand builds the detached-launch command for a platform.
// Windows runs the NSIS installer directly with NO silent flags: the
// user must see the wizard and choose the install path. macOS/Linux
// hand archives/images to the OS opener; a Linux AppImage runs
// directly. Anything outside the whitelist is refused.
func launchCommand(goos, p string) (name string, args []string, err error) {
	lower := strings.ToLower(p)
	switch goos {
	case "windows":
		if strings.HasSuffix(lower, ".exe") {
			return p, nil, nil
		}
	case "darwin":
		if strings.HasSuffix(lower, ".dmg") || strings.HasSuffix(lower, ".pkg") ||
			strings.HasSuffix(lower, ".zip") {
			return "open", []string{p}, nil
		}
	case "linux":
		if strings.HasSuffix(lower, ".appimage") {
			return p, nil, nil
		}
		if strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".tar.gz") ||
			strings.HasSuffix(lower, ".tgz") {
			return "xdg-open", []string{p}, nil
		}
	}
	return "", nil, fmt.Errorf("%s 平台不支持直接启动该文件: %s", goos, filepath.Base(p))
}

// startDetached starts cmd detached from this process (own process
// group/session, see detach_*.go) and reaps it in the background so
// the installer survives the app exiting — the normal update flow is
// launch installer, then quit so files can be replaced. A var so
// tests can capture the command instead of launching anything.
var startDetached = func(cmd *exec.Cmd) error {
	detachProcess(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // reap; exit status is the installer's business
	return nil
}

// LaunchInstaller starts a downloaded installer/archive for the user.
// The file must exist, be a regular file, and carry a whitelisted
// extension for this platform. It is never deleted or modified
// (beyond +x on a Linux AppImage) and no silent-install flags are
// passed: the user sees the wizard and picks the path.
func LaunchInstaller(p string) error {
	fi, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("安装包不存在: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 {
		return fmt.Errorf("安装包不是有效文件: %s", filepath.Base(p))
	}
	name, args, err := launchCommand(runtime.GOOS, p)
	if err != nil {
		return err
	}
	if runtime.GOOS == "linux" && strings.HasSuffix(strings.ToLower(p), ".appimage") &&
		fi.Mode()&0o111 == 0 {
		if err := os.Chmod(p, fi.Mode().Perm()|0o755); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	if name == p {
		name = abs
	} else {
		args = []string{abs}
	}
	cmd := exec.Command(name, args...)
	cmd.Dir = filepath.Dir(abs)
	if err := startDetached(cmd); err != nil {
		return fmt.Errorf("启动安装程序失败: %w", err)
	}
	return nil
}
