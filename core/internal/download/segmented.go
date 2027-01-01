package download

// Multi-connection segmented media download (next version, unreleased).
//
// fetchSegmented is the segmented sibling of fetch: it probes Range
// support with a 1-byte request, and for large files downloads missing
// byte intervals in parallel with WriteAt into the same .part file.
// Anything it cannot segment safely (no Range support, unknown total,
// small file) falls back to the existing single-connection fetch.
//
// Resume contract (never splice):
//   - completed intervals live in dest+".segments.json", written
//     atomically (temp file + rename) after the data itself is synced;
//   - the state is bound to URL + ETag/Last-Modified + total. A probe
//     that disagrees on any of them discards state AND .part and
//     downloads fresh; a server that offers no validator at all never
//     gets its old intervals trusted across calls;
//   - while segmented state exists the .part is pre-sized to the full
//     total (sparse holes for missing intervals), so the plain fetch
//     must never be pointed at it directly: fetch would read the file
//     size as a contiguous resume offset. Route through fetchSegmented
//     whenever the sidecar exists, or delete both files first. The
//     fallback paths below sanitize the .part (truncate to the proven
//     contiguous prefix) before handing it to fetch;
//   - every segment response must be 206 with an exact Content-Range
//     (start/end/total) and matching validators, or the attempt is
//     retried / the whole download restarts fresh — bytes from two
//     versions of the resource are never mixed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// segMinBytes: below this the probe+state overhead is not worth it.
	segMinBytes = 8 << 20
	// segMaxConns caps workers. safeClient allows 8 connections per
	// host; more workers would only queue inside the transport while
	// their idle timers run.
	segMaxConns = 8
	// segChunkMin/Max bound the work-unit size: small enough for load
	// balance and cheap resume, large enough to amortize requests.
	segChunkMin = 1 << 20
	segChunkMax = 8 << 20
	// segMaxRetries is the per-unit (and probe) retry budget for
	// dropped connections, stalls, 408/429 and 5xx.
	segMaxRetries = 3
)

// errSegRestart means the resource changed under us (validator flip,
// Range suddenly ignored, 416): discard everything and start over.
var errSegRestart = errors.New("分片下载资源已变化，重新下载")

type segInterval struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"` // exclusive
}

type segState struct {
	Version      int           `json:"version"`
	URL          string        `json:"url"`
	ETag         string        `json:"etag,omitempty"`
	LastModified string        `json:"last_modified,omitempty"`
	Total        int64         `json:"total"`
	Done         []segInterval `json:"done,omitempty"`
}

func segStatePath(dest string) string { return dest + ".segments.json" }

// segProgress aggregates byte counts from all workers and reports a
// monotonic (done, total) stream. The callback runs under the lock so
// reports cannot overtake each other; it must be quick and must not
// call back into the download.
type segProgress struct {
	mu       sync.Mutex
	cb       func(done, total int64)
	done     int64
	lastDone int64
}

func (p *segProgress) report(done, total int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done = done
	p.emitLocked(total)
}

func (p *segProgress) add(n, total int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done += n
	p.emitLocked(total)
}

// wrap adapts the single-connection fetch progress (which can reset on
// its internal restart) into the same monotonic stream.
func (p *segProgress) wrap() func(done, total int64) {
	return func(done, total int64) { p.report(done, total) }
}

func (p *segProgress) emitLocked(total int64) {
	if p.cb == nil {
		return
	}
	done := p.done
	if done < p.lastDone {
		done = p.lastDone // restart pass: never report backwards
	}
	if total > 0 && done > total {
		done = total
	}
	p.lastDone = done
	p.cb(done, total)
}

// fetchSegmented downloads rawURL to dest (a .part path) using up to
// connections parallel Range requests, falling back to fetch when
// segmentation is impossible or not worthwhile. expectedTotal>0 (from
// capture FileSize) must match the server total. On cancellation or
// failure the .part, meta.json and segments state are kept so the next
// call only fetches the missing intervals. On success the segments
// state is removed and meta.json describes the completed file, exactly
// like fetch leaves it.
func (m *Manager) fetchSegmented(ctx context.Context, rawURL, dest string, expectedTotal int64, connections int, progress func(done, total int64)) error {
	if err := m.ValidateURL(rawURL); err != nil {
		return err
	}
	if dir := filepath.Dir(dest); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if connections <= 0 {
		connections = 4
	}
	if connections > segMaxConns {
		connections = segMaxConns
	}
	reporter := &segProgress{cb: progress}

	// At most two passes: a mid-download validator flip restarts fresh.
	for pass := 0; pass < 2; pass++ {
		pr, err := m.segProbe(ctx, rawURL)
		if err != nil {
			return err
		}
		if pr.total > 0 && expectedTotal > 0 && pr.total != expectedTotal {
			return fmt.Errorf("服务器总长 %d 与捕获 FileSize %d 不一致，拒绝下载", pr.total, expectedTotal)
		}
		if pr.total > maxDownloadBytes {
			return fmt.Errorf("下载总长 %d 超过安全上限 %d 字节，拒绝下载", pr.total, maxDownloadBytes)
		}
		if !pr.rangeOK || pr.total < segMinBytes {
			// Single-connection fallback. Sanitize first: a leftover
			// segmented .part is pre-sized with holes and must not be
			// handed to fetch as if it were a contiguous prefix.
			complete, err := segSanitizeForFallback(dest, rawURL, expectedTotal)
			if err != nil {
				return err
			}
			if complete {
				reporter.report(pr.total, pr.total)
				return nil
			}
			return m.fetch(ctx, rawURL, dest, expectedTotal, reporter.wrap())
		}
		err = m.segDownload(ctx, rawURL, dest, pr, connections, reporter)
		if errors.Is(err, errSegRestart) && pass == 0 {
			segWipe(dest)
			continue
		}
		return err
	}
	return fmt.Errorf("分片下载重试后仍失败")
}

type segProbeResult struct {
	rangeOK      bool
	total        int64 // -1 when unknown
	etag         string
	lastModified string
}

// segProbe asks for byte 0 only. 206 + Content-Range proves Range
// support and yields total/validators; 200 means Range is ignored
// (body closed unread, fetch will re-request); transient failures get
// a bounded retry.
func (m *Manager) segProbe(ctx context.Context, rawURL string) (segProbeResult, error) {
	var lastErr error
	for attempt := 0; attempt <= segMaxRetries; attempt++ {
		if attempt > 0 {
			if err := segSleep(ctx, segBackoff(attempt-1, 0, 0)); err != nil {
				return segProbeResult{}, err
			}
		}
		pr, retryable, err := m.segProbeOnce(ctx, rawURL)
		if err == nil {
			return pr, nil
		}
		lastErr = err
		if !retryable {
			return segProbeResult{}, err
		}
	}
	return segProbeResult{}, lastErr
}

func (m *Manager) segProbeOnce(ctx context.Context, rawURL string) (segProbeResult, bool, error) {
	reqCtx, cancel, _, _, stopIdle := m.segRequestCtx(ctx)
	defer stopIdle()
	defer cancel()

	req, err := m.segNewRequest(reqCtx, rawURL, "bytes=0-0", "", "")
	if err != nil {
		return segProbeResult{}, false, err
	}
	resp, err := m.segClient().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return segProbeResult{}, false, fmt.Errorf("下载取消（已保留续传文件）: %w", ctx.Err())
		}
		return segProbeResult{}, true, err // network drop / stall: retry
	}
	defer resp.Body.Close()

	pr := segProbeResult{
		total:        -1,
		etag:         resp.Header.Get("ETag"),
		lastModified: resp.Header.Get("Last-Modified"),
	}
	switch resp.StatusCode {
	case http.StatusPartialContent:
		start, end, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
		if !ok || start != 0 || end != 0 {
			return segProbeResult{}, true, fmt.Errorf("探活 206 Content-Range 不合法: %q", resp.Header.Get("Content-Range"))
		}
		pr.rangeOK = true
		pr.total = total // may be -1 (unknown): caller falls back
		return pr, false, nil
	case http.StatusOK:
		pr.total = resp.ContentLength
		return pr, false, nil // Range ignored: fall back
	case http.StatusRequestedRangeNotSatisfiable:
		_, _, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
		if ok {
			pr.total = total
		}
		return pr, false, nil // empty/odd resource: fetch decides
	case http.StatusRequestTimeout, http.StatusTooManyRequests:
		return segProbeResult{}, true, fmt.Errorf("探活失败 HTTP %d", resp.StatusCode)
	default:
		if resp.StatusCode >= 500 {
			return segProbeResult{}, true, fmt.Errorf("探活失败 HTTP %d", resp.StatusCode)
		}
		return segProbeResult{}, false, fmt.Errorf("下载失败 HTTP %d", resp.StatusCode)
	}
}

// segDownload runs the parallel transfer for a probed resource.
func (m *Manager) segDownload(ctx context.Context, rawURL, dest string, pr segProbeResult, connections int, reporter *segProgress) error {
	total := pr.total
	done, complete, err := segInitialDone(dest, rawURL, pr)
	if err != nil {
		return err
	}
	if complete {
		os.Remove(segStatePath(dest))
		saveMeta(dest, partMeta{URL: rawURL, ETag: pr.etag, LastModified: pr.lastModified, Total: total})
		reporter.report(total, total)
		return nil
	}

	f, err := os.OpenFile(dest, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	// Fresh start (no trusted intervals): zero any stale content before
	// pre-sizing, so holes can never expose bytes from another resource.
	if len(done) == 0 {
		if err := f.Truncate(0); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Truncate(total); err != nil {
		f.Close()
		return err
	}

	coord := &segCoordinator{
		dest: dest,
		f:    f,
		state: segState{
			Version: 1, URL: rawURL, ETag: pr.etag,
			LastModified: pr.lastModified, Total: total, Done: done,
		},
	}
	// Persist state + meta before any worker starts: a crash from here
	// on always leaves a consistent (state, .part) pair.
	if err := coord.saveLocked(); err != nil {
		f.Close()
		return err
	}
	saveMeta(dest, partMeta{URL: rawURL, ETag: pr.etag, LastModified: pr.lastModified, Total: total})
	reporter.report(segDoneBytes(done), total)

	jobs := segSplitMissing(done, total, segChunkSize(total, connections))
	if len(jobs) == 0 {
		return coord.finish(reporter)
	}
	workers := connections
	if workers > len(jobs) {
		workers = len(jobs)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	var errMu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
		cancelRun()
	}

	jobCh := make(chan segInterval, len(jobs))
	for _, j := range jobs {
		jobCh <- j
	}
	close(jobCh)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobCh {
				if runCtx.Err() != nil {
					return
				}
				if err := m.segWorker(runCtx, rawURL, pr, job, coord, reporter); err != nil {
					recordErr(err)
					return
				}
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		// Keep .part + state for an exact resume. Workers already
		// committed their partial intervals on the way out.
		f.Sync()
		coord.mu.Lock()
		coord.saveLocked()
		coord.mu.Unlock()
		f.Close()
		if ctx.Err() != nil && !errors.Is(firstErr, errSegRestart) {
			return fmt.Errorf("下载取消（已保留续传文件）: %w", ctx.Err())
		}
		return firstErr
	}
	return coord.finish(reporter)
}

// segInitialDone decides which intervals of an existing .part may be
// trusted for this probe. Anything unprovable is discarded (the caller
// truncates), never spliced.
func segInitialDone(dest, rawURL string, pr segProbeResult) (done []segInterval, complete bool, err error) {
	total := pr.total
	fi, statErr := os.Stat(dest)
	var size int64 = -1
	if statErr == nil {
		size = fi.Size()
	}

	if st, exists, valid := segLoadState(dest); exists {
		if valid && st.URL == rawURL && st.Total == total && size == total &&
			segValidatorsMatch(st.ETag, st.LastModified, pr.etag, pr.lastModified) {
			if segCoversAll(st.Done, total) {
				return st.Done, true, nil
			}
			return st.Done, false, nil
		}
		// State belongs to another resource/version, or the .part was
		// tampered with: drop both, download fresh.
		segWipe(dest)
		return nil, false, nil
	}

	// No segment state: a contiguous prefix left by single-connection
	// fetch may be adopted, but only with matching meta validators.
	meta := loadMeta(dest)
	if size > 0 && meta.URL == rawURL && (meta.Total == 0 || meta.Total == total) &&
		segValidatorsMatch(meta.ETag, meta.LastModified, pr.etag, pr.lastModified) {
		if size == total && meta.Total == total {
			return nil, true, nil
		}
		if size < total {
			return []segInterval{{Start: 0, End: size}}, false, nil
		}
	}
	if size > 0 {
		segWipe(dest) // unprovable bytes: never splice onto them
	}
	return nil, false, nil
}

// segSanitizeForFallback makes a leftover segmented .part safe for the
// single-connection fetch: either it is already complete, or it is
// truncated to its proven contiguous prefix (fetch then resumes with
// If-Range validation), or it is removed. Returns complete=true when
// no transfer is needed at all.
func segSanitizeForFallback(dest, rawURL string, expectedTotal int64) (bool, error) {
	st, exists, valid := segLoadState(dest)
	if !exists {
		return false, nil
	}
	if !valid || st.URL != rawURL {
		segWipe(dest)
		return false, nil
	}
	fi, err := os.Stat(dest)
	if err != nil {
		segWipe(dest)
		return false, nil
	}
	if segCoversAll(st.Done, st.Total) && fi.Size() == st.Total {
		if expectedTotal > 0 && expectedTotal != st.Total {
			return false, fmt.Errorf("已下载大小 %d 与预期 %d 不一致", st.Total, expectedTotal)
		}
		os.Remove(segStatePath(dest))
		saveMeta(dest, partMeta{URL: st.URL, ETag: st.ETag, LastModified: st.LastModified, Total: st.Total})
		return true, nil
	}
	prefix := int64(0)
	if len(st.Done) > 0 && st.Done[0].Start == 0 {
		prefix = st.Done[0].End
	}
	if prefix > fi.Size() {
		prefix = 0 // state claims bytes the file does not have
	}
	if err := os.Truncate(dest, prefix); err != nil {
		segWipe(dest)
		return false, nil
	}
	if prefix > 0 {
		saveMeta(dest, partMeta{URL: st.URL, ETag: st.ETag, LastModified: st.LastModified, Total: st.Total})
	} else {
		os.Remove(dest + ".meta.json")
	}
	os.Remove(segStatePath(dest))
	return false, nil
}

func segWipe(dest string) {
	os.Remove(dest)
	os.Remove(dest + ".meta.json")
	os.Remove(segStatePath(dest))
}

// segCoordinator owns the on-disk state; workers commit intervals
// through it. Data is synced before the state that claims it.
type segCoordinator struct {
	mu    sync.Mutex
	dest  string
	f     *os.File
	state segState
}

func (c *segCoordinator) commit(iv segInterval) error {
	if iv.End <= iv.Start {
		return nil
	}
	if err := c.f.Sync(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.Done = segMerge(append(c.state.Done, iv))
	return c.saveLocked()
}

// saveLocked atomically replaces the state file. Caller holds c.mu,
// except during setup before workers start.
func (c *segCoordinator) saveLocked() error {
	b, err := json.Marshal(c.state)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.dest), ".wcd-segments-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, segStatePath(c.dest)); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

// finish verifies coverage and size, then drops the segment state and
// leaves meta.json describing the completed file (fetch-compatible).
func (c *segCoordinator) finish(reporter *segProgress) error {
	c.mu.Lock()
	done := append([]segInterval(nil), c.state.Done...)
	total := c.state.Total
	c.mu.Unlock()
	if !segCoversAll(done, total) {
		c.f.Close()
		return fmt.Errorf("分片下载不完整: %d/%d 字节（已保留续传文件）", segDoneBytes(done), total)
	}
	if err := c.f.Sync(); err != nil {
		c.f.Close()
		return err
	}
	fi, err := c.f.Stat()
	if err != nil {
		c.f.Close()
		return err
	}
	if fi.Size() != total {
		c.f.Close()
		return fmt.Errorf("下载大小 %d 与总长 %d 不一致（已保留续传文件）", fi.Size(), total)
	}
	if err := c.f.Close(); err != nil {
		return err
	}
	os.Remove(segStatePath(c.dest))
	saveMeta(c.dest, partMeta{
		URL: c.state.URL, ETag: c.state.ETag,
		LastModified: c.state.LastModified, Total: total,
	})
	reporter.report(total, total)
	return nil
}

// segWorker downloads one interval, retrying transient failures from
// the exact byte it reached. Partial progress is committed on every
// exit path so a cancel/crash only re-fetches what is truly missing.
func (m *Manager) segWorker(ctx context.Context, rawURL string, pr segProbeResult, job segInterval, coord *segCoordinator, reporter *segProgress) error {
	var written int64 // contiguous bytes of job already in the .part
	commit := func() error {
		if written == 0 {
			return nil
		}
		return coord.commit(segInterval{Start: job.Start, End: job.Start + written})
	}
	for attempt := 0; ; attempt++ {
		retryable, retryAfter, err := m.segFetchRange(ctx, rawURL, pr, job, &written, coord, reporter)
		if cerr := commit(); cerr != nil && err == nil {
			err = cerr
			retryable = false
		}
		if err == nil {
			return nil
		}
		if errors.Is(err, errSegRestart) || ctx.Err() != nil {
			return err
		}
		if !retryable || attempt >= segMaxRetries {
			return err
		}
		if serr := segSleep(ctx, segBackoff(attempt, job.Start, retryAfter)); serr != nil {
			return serr
		}
	}
}

// segFetchRange performs one attempt at job[written:]. It validates
// status, Content-Range and validators before writing a single byte,
// and never writes past the interval end.
func (m *Manager) segFetchRange(ctx context.Context, rawURL string, pr segProbeResult, job segInterval, written *int64, coord *segCoordinator, reporter *segProgress) (bool, time.Duration, error) {
	start := job.Start + *written
	if start >= job.End {
		return false, 0, nil
	}
	reqCtx, cancel, idleFired, resetIdle, stopIdle := m.segRequestCtx(ctx)
	defer stopIdle()
	defer cancel()

	req, err := m.segNewRequest(reqCtx, rawURL,
		fmt.Sprintf("bytes=%d-%d", start, job.End-1), pr.etag, pr.lastModified)
	if err != nil {
		return false, 0, err
	}
	resp, err := m.segClient().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, 0, ctx.Err()
		}
		return true, 0, err // drop or stall before headers
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusPartialContent:
	case http.StatusOK, http.StatusRequestedRangeNotSatisfiable:
		// Range ignored or If-Range validator no longer matches: the
		// resource changed; these bytes must not join the old ones.
		return false, 0, fmt.Errorf("%w（分片收到 HTTP %d）", errSegRestart, resp.StatusCode)
	case http.StatusRequestTimeout, http.StatusTooManyRequests:
		return true, segRetryAfter(resp.Header.Get("Retry-After")),
			fmt.Errorf("分片下载 HTTP %d", resp.StatusCode)
	default:
		if resp.StatusCode >= 500 {
			return true, segRetryAfter(resp.Header.Get("Retry-After")),
				fmt.Errorf("分片下载 HTTP %d", resp.StatusCode)
		}
		return false, 0, fmt.Errorf("分片下载失败 HTTP %d", resp.StatusCode)
	}

	cs, ce, ct, ok := parseContentRange(resp.Header.Get("Content-Range"))
	if !ok || cs != start || ce != job.End-1 || ct != pr.total {
		return true, 0, fmt.Errorf("206 Content-Range 与请求不符: %q（请求 %d-%d/%d）",
			resp.Header.Get("Content-Range"), start, job.End-1, pr.total)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != job.End-start {
		return true, 0, fmt.Errorf("206 长度 %d 与 Content-Range 不符", resp.ContentLength)
	}
	if !segValidatorsCompatible(pr.etag, pr.lastModified,
		resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")) {
		return false, 0, fmt.Errorf("%w（分片校验符已变化）", errSegRestart)
	}

	buf := make([]byte, 128<<10)
	sinceCommit := int64(0)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			resetIdle()
			remain := job.End - (job.Start + *written)
			if int64(n) > remain {
				return false, 0, fmt.Errorf("%w（服务器返回字节超过分片范围）", errSegRestart)
			}
			if err := segWriteAt(coord.f, buf[:n], job.Start+*written); err != nil {
				return false, 0, err
			}
			*written += int64(n)
			sinceCommit += int64(n)
			reporter.add(int64(n), pr.total)
			if sinceCommit >= segChunkMin {
				sinceCommit = 0
				if err := coord.commit(segInterval{Start: job.Start, End: job.Start + *written}); err != nil {
					return false, 0, err
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			if ctx.Err() != nil {
				return false, 0, ctx.Err()
			}
			if idleFired.Load() {
				return true, 0, fmt.Errorf("分片下载停滞超时（%s 无数据）", m.idleTimeout())
			}
			return true, 0, rerr // connection dropped mid-segment
		}
	}
	if job.Start+*written != job.End {
		return true, 0, fmt.Errorf("分片下载不完整: %d/%d 字节", *written, job.End-job.Start)
	}
	return false, 0, nil
}

func segWriteAt(f *os.File, b []byte, off int64) error {
	for len(b) > 0 {
		n, err := f.WriteAt(b, off)
		if n > 0 {
			b = b[n:]
			off += int64(n)
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// --- request plumbing (mirrors fetchOnce) ---

func (m *Manager) segClient() *http.Client {
	client := *m.client() // copy: per-request redirect policy
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("重定向次数过多")
		}
		return m.ValidateURL(r.URL.String())
	}
	return &client
}

func (m *Manager) segNewRequest(ctx context.Context, rawURL, rangeHdr, etag, lastModified string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Referer", "https://channels.weixin.qq.com/")
	req.Header.Set("Range", rangeHdr)
	// If-Range only with a strong ETag (a weak validator never matches
	// per RFC 9110 and would force a full 200 body every time).
	if etag != "" && !strings.HasPrefix(etag, "W/") {
		req.Header.Set("If-Range", etag)
	} else if lastModified != "" {
		req.Header.Set("If-Range", lastModified)
	}
	return req, nil
}

// segRequestCtx derives a context cancelled after idleTimeout with no
// reset (the body loop re-arms it per chunk). idleFired distinguishes
// a stall from a parent cancellation.
func (m *Manager) segRequestCtx(parent context.Context) (ctx context.Context, cancel context.CancelFunc, idleFired *atomic.Bool, resetIdle, stopIdle func()) {
	ctx, cancel = context.WithCancel(parent)
	var fired atomic.Bool
	timeout := m.idleTimeout()
	timer := time.AfterFunc(timeout, func() {
		fired.Store(true)
		cancel()
	})
	resetIdle = func() { timer.Reset(timeout) }
	stopIdle = func() { timer.Stop() }
	return ctx, cancel, &fired, resetIdle, stopIdle
}

// --- state / interval helpers ---

func segLoadState(dest string) (segState, bool, bool) {
	f, err := os.Open(segStatePath(dest))
	if err != nil {
		return segState{}, false, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return segState{}, true, false
	}
	var st segState
	if json.Unmarshal(b, &st) != nil || st.Version != 1 || st.URL == "" || st.Total <= 0 {
		return segState{}, true, false
	}
	for _, iv := range st.Done {
		if iv.Start < 0 || iv.End <= iv.Start || iv.End > st.Total {
			return segState{}, true, false
		}
	}
	st.Done = segMerge(st.Done)
	return st, true, true
}

// segValidatorsMatch decides whether stored intervals may be trusted
// against a fresh probe: at least one validator must be present on
// both sides and equal, and none may conflict. No validator at all
// means the resource identity cannot be proven — do not trust.
func segValidatorsMatch(aETag, aLM, bETag, bLM string) bool {
	matched := false
	if aETag != "" && bETag != "" {
		if aETag != bETag {
			return false
		}
		matched = true
	}
	if aLM != "" && bLM != "" {
		if aLM != bLM {
			return false
		}
		matched = true
	}
	return matched
}

// segValidatorsCompatible is the per-segment check: a response that
// omits validators is fine (the probe already bound them), but one
// that contradicts them means the resource flipped mid-download.
func segValidatorsCompatible(etag, lm, respETag, respLM string) bool {
	if etag != "" && respETag != "" && etag != respETag {
		return false
	}
	if lm != "" && respLM != "" && lm != respLM {
		return false
	}
	return true
}

func segMerge(ivs []segInterval) []segInterval {
	if len(ivs) == 0 {
		return nil
	}
	sorted := append([]segInterval(nil), ivs...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Start != sorted[j].Start {
			return sorted[i].Start < sorted[j].Start
		}
		return sorted[i].End < sorted[j].End
	})
	out := []segInterval{sorted[0]}
	for _, iv := range sorted[1:] {
		last := &out[len(out)-1]
		if iv.Start <= last.End {
			if iv.End > last.End {
				last.End = iv.End
			}
		} else {
			out = append(out, iv)
		}
	}
	return out
}

func segDoneBytes(done []segInterval) int64 {
	var n int64
	for _, iv := range done {
		n += iv.End - iv.Start
	}
	return n
}

func segCoversAll(done []segInterval, total int64) bool {
	return len(done) == 1 && done[0].Start == 0 && done[0].End == total
}

func segChunkSize(total int64, connections int) int64 {
	chunk := total / int64(connections*4)
	if chunk < segChunkMin {
		chunk = segChunkMin
	}
	if chunk > segChunkMax {
		chunk = segChunkMax
	}
	return chunk
}

// segSplitMissing cuts the complement of done into work units.
func segSplitMissing(done []segInterval, total, chunk int64) []segInterval {
	var jobs []segInterval
	var cur int64
	emit := func(from, to int64) {
		for from < to {
			end := from + chunk
			if end > to {
				end = to
			}
			jobs = append(jobs, segInterval{Start: from, End: end})
			from = end
		}
	}
	for _, iv := range done {
		if iv.Start > cur {
			emit(cur, iv.Start)
		}
		if iv.End > cur {
			cur = iv.End
		}
	}
	if cur < total {
		emit(cur, total)
	}
	return jobs
}

func segBackoff(attempt int, seed int64, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		if retryAfter > 10*time.Second {
			return 10 * time.Second
		}
		return retryAfter
	}
	d := 200 * time.Millisecond << attempt
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	// Deterministic jitter so parallel workers do not retry in lockstep.
	d += time.Duration((seed>>20+int64(attempt)*37)%100) * time.Millisecond
	return d
}

func segRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func segSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
