// Package download fetches media with Range resume, then decrypts and
// (optionally) extracts audio via FFmpeg.
//
// Safety contract:
//   - media/cover URLs must be https on an allowed CDN host, redirects are
//     re-validated hop by hop, and dialing uses the SSRF-safe dialer;
//   - resume is bound to the exact URL via a sidecar meta file (ETag /
//     Last-Modified / total); a 206 must carry a matching Content-Range,
//     ETag and total or the download restarts instead of splicing;
//     416 with offset==total means already-complete, otherwise restart;
//   - verification failure deletes the corrupt product but KEEPS the
//     resumable .part; decrypt/extract never overwrite existing files;
//   - output names are byte-truncated to fit filename limits (no
//     uniquePath spin), same-name tasks are serialized/claimed, and a
//     stalled transfer is cancelled by an idle timeout.
package download

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"wcd/internal/capture"
	"wcd/internal/decrypt"
	"wcd/internal/ffmpeg"
	"wcd/internal/rules"
	"wcd/internal/safehttp"
)

// maxDownloadBytes is a hard sanity cap for transfers whose total is
// unknown (chunked, no captured FileSize): a runaway stream must not
// fill the disk. 32 GiB is far beyond any Channels video.
const maxDownloadBytes = 32 << 30

type Mode string

const (
	ModeVideo      Mode = "video"
	ModeAudio      Mode = "audio"
	ModeVideoAudio Mode = "video_audio"
)

type Task struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Author   string  `json:"author,omitempty"`
	CoverURL string  `json:"cover_url,omitempty"`
	Mode     Mode    `json:"mode"`
	Status   string  `json:"status"` // queued|downloading|decrypting|extracting|paused|cancelled|done|failed
	Progress float64 `json:"progress"`
	// DownloadedBytes/TotalBytes are the media transfer counters
	// (0 = unknown); speed is derived by the API layer from polls.
	DownloadedBytes int64     `json:"downloaded_bytes,omitempty"`
	TotalBytes      int64     `json:"total_bytes,omitempty"`
	OutFiles        []string  `json:"out_files,omitempty"`
	Error           string    `json:"error,omitempty"`
	Warning         string    `json:"warning,omitempty"` // non-fatal (e.g. metadata)
	CreatedAt       time.Time `json:"created_at"`
}

// DefaultAllowedHosts are the CDN roots media/cover URLs may live under.
var DefaultAllowedHosts = []string{"video.qq.com", "weixin.qq.com", "qpic.cn", "qlogo.cn"}

// Dirs are the per-kind output directories: video files (and the
// resumable .part), extracted audio, and cover images each land in
// their own folder. Empty fields fall back to Manager.Dir.
type Dirs struct {
	Video string `json:"video_dir"`
	Audio string `json:"audio_dir"`
	Image string `json:"image_dir"`
}

type Manager struct {
	Dir    string
	Dirs   Dirs // per-kind dirs; empty field = Dir
	FFmpeg *ffmpeg.Tool
	Client *http.Client
	// AllowedHosts overrides DefaultAllowedHosts when non-empty.
	AllowedHosts []string
	// IdleTimeout cancels a transfer with no bytes for this long (0 = 60s).
	IdleTimeout time.Duration
	// MaxConcurrent caps simultaneously running tasks (0 = 4). Extra
	// tasks stay queued instead of each opening a transfer at once.
	MaxConcurrent int
	// MaxQueued caps queued+running tasks (0 = 64). Beyond it Enqueue
	// returns an immediately-failed task instead of spawning an
	// unbounded number of queued goroutines.
	MaxQueued int

	// HistoryPath, when set via SetHistoryPath, persists task history
	// (0600) so pause/retry survive restarts. Empty = memory only.
	HistoryPath string

	allowInsecureHTTP bool // tests only
	ctl               map[string]*taskControl

	mu            sync.Mutex
	tasks         []*Task
	seq           int
	claimed       map[string]bool
	defaultClient *http.Client
	runSem        chan struct{}
	keyMu         sync.Mutex
	keyLock       map[string]*keyLockEntry
}

// keyLockEntry is a refcounted per-key mutex: refs counts the holder plus
// every waiter that has looked the entry up, so the map entry can be
// deleted the moment the last user releases it (no unbounded growth
// across distinct titles/URLs, and no waiter can be stranded on an
// orphaned mutex while a newcomer creates a second one for the same key).
type keyLockEntry struct {
	mu   sync.Mutex
	refs int
}

func NewManager(dir string, ff *ffmpeg.Tool) *Manager {
	return &Manager{Dir: dir, FFmpeg: ff, Client: safeClient(),
		claimed: map[string]bool{}, keyLock: map[string]*keyLockEntry{}}
}

// NewManagerDirs builds a manager with separate video/audio/image dirs.
func NewManagerDirs(dirs Dirs, ff *ffmpeg.Tool) *Manager {
	m := NewManager(dirs.Video, ff)
	m.Dirs = dirs
	return m
}

// ResolvedDirs returns the effective per-kind dirs (fallback to Dir).
func (m *Manager) ResolvedDirs() Dirs {
	d := m.Dirs
	if d.Video == "" {
		d.Video = m.Dir
	}
	if d.Audio == "" {
		d.Audio = m.Dir
	}
	if d.Image == "" {
		d.Image = m.Dir
	}
	return d
}

// safeClient is the media-download shape of the shared safehttp
// factory: SSRF-safe dialer, no proxy chaining, per-host connection
// cap 8. Redirects are re-validated per request in fetchOnce.
func safeClient() *http.Client {
	return safehttp.NewClient(safehttp.Options{MaxConnsPerHost: 8})
}

func (m *Manager) client() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.defaultClient == nil {
		m.defaultClient = safeClient()
	}
	return m.defaultClient
}

// acquireRun takes a concurrency slot, honouring ctx cancellation while
// queued. The returned release must be called exactly once.
func (m *Manager) acquireRun(ctx context.Context) (func(), error) {
	m.mu.Lock()
	if m.runSem == nil {
		n := m.MaxConcurrent
		if n <= 0 {
			n = 4
		}
		m.runSem = make(chan struct{}, n)
	}
	sem := m.runSem
	m.mu.Unlock()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *Manager) idleTimeout() time.Duration {
	if m.IdleTimeout > 0 {
		return m.IdleTimeout
	}
	return 60 * time.Second
}

func (m *Manager) allowedHosts() []string {
	if len(m.AllowedHosts) > 0 {
		return m.AllowedHosts
	}
	return DefaultAllowedHosts
}

// ValidateURL enforces https + allowed host + no userinfo + port 443.
func (m *Manager) ValidateURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("下载地址不合法")
	}
	if u.User != nil {
		return fmt.Errorf("下载地址不允许带用户信息")
	}
	if u.Scheme != "https" && !(m.allowInsecureHTTP && u.Scheme == "http") {
		return fmt.Errorf("下载地址必须是 https: %s", u.Scheme)
	}
	if p := u.Port(); p != "" && p != "443" && !(m.allowInsecureHTTP && u.Scheme == "http") {
		return fmt.Errorf("下载地址端口不允许: %s", p)
	}
	host := rules.NormalizeHost(u.Host)
	for _, pat := range m.allowedHosts() {
		if host == rules.NormalizeHost(pat) || rules.HostMatchesPattern(host, pat) {
			return nil
		}
	}
	return fmt.Errorf("下载域名不在允许名单内: %s", host)
}

func (m *Manager) Tasks() []Task {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Task, len(m.tasks))
	for i, t := range m.tasks {
		out[i] = *t
		out[i].OutFiles = append([]string(nil), t.OutFiles...)
	}
	return out
}

// Enqueue starts an async download+decrypt (+audio) task.
func (m *Manager) Enqueue(ctx context.Context, item capture.Item, mode Mode) *Task {
	return m.EnqueueWithOptions(ctx, item, mode, Options{})
}

// EnqueueWithOptions is Enqueue with per-task UI choices (template,
// audio format, metadata, connections).
func (m *Manager) EnqueueWithOptions(ctx context.Context, item capture.Item, mode Mode, opts Options) *Task {
	opts = opts.normalized()
	if mode != ModeAudio && mode != ModeVideoAudio {
		mode = ModeVideo
	}
	maxQueued := m.MaxQueued
	if maxQueued <= 0 {
		maxQueued = 64
	}
	m.mu.Lock()
	active := 0
	for _, existing := range m.tasks {
		if !isTerminal(existing.Status) && existing.Status != "paused" {
			active++
		}
	}
	m.seq++
	t := &Task{ID: fmt.Sprintf("t%d", m.seq), Title: item.Title, Author: item.Author, CoverURL: item.CoverURL, Mode: mode, Status: "queued", CreatedAt: time.Now(), TotalBytes: expectedSize(item)}
	if active >= maxQueued {
		t.Status = "failed"
		t.Error = fmt.Sprintf("下载队列已满（%d 个任务进行中），请等已有任务完成后再试", active)
	}
	m.tasks = append(m.tasks, t)
	m.controls()[t.ID] = &taskControl{item: item, opts: opts}
	if len(m.tasks) > 200 { // cap task history
		dropped := m.tasks[:len(m.tasks)-200]
		for _, d := range dropped {
			if isTerminal(d.Status) || d.Status == "paused" {
				delete(m.ctl, d.ID)
			}
		}
		m.tasks = append([]*Task(nil), m.tasks[len(m.tasks)-200:]...)
	}
	m.saveHistoryLocked()
	m.mu.Unlock()
	if t.Status == "failed" {
		return t
	}
	go m.run(ctx, t, item, opts)
	return t
}

func (m *Manager) set(t *Task, status string, progress float64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t.Status = status
	if progress >= 0 {
		if progress > 1 {
			progress = 1
		}
		t.Progress = progress
	}
	if err != nil {
		t.Error = err.Error()
	}
	if status != "downloading" {
		m.saveHistoryLocked()
	}
}

// lockKey serializes tasks that would share a .part / output base name.
// The returned unlock is idempotent and removes the map entry when the
// last holder/waiter for the key is done, so keyLock stays bounded by
// the number of keys actively in use.
func (m *Manager) lockKey(key string) func() {
	m.keyMu.Lock()
	if m.keyLock == nil {
		m.keyLock = map[string]*keyLockEntry{}
	}
	e, ok := m.keyLock[key]
	if !ok {
		e = &keyLockEntry{}
		m.keyLock[key] = e
	}
	e.refs++ // claim before blocking: entry survives while we wait
	m.keyMu.Unlock()

	e.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			e.mu.Unlock()
			m.keyMu.Lock()
			e.refs--
			if e.refs == 0 {
				delete(m.keyLock, key)
			}
			m.keyMu.Unlock()
		})
	}
}

// claimPath returns a unique path and claims it against concurrent tasks
// until release is called.
func (m *Manager) claimPath(p string) (string, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.claimed == nil {
		m.claimed = map[string]bool{}
	}
	cand := uniquePathLocked(p, m.claimed)
	m.claimed[cand] = true
	return cand, func() {
		m.mu.Lock()
		delete(m.claimed, cand)
		m.mu.Unlock()
	}
}

func expectedSize(item capture.Item) int64 {
	for _, sp := range item.Specs {
		if sp.URL == item.MediaURL && sp.FileSize > 0 {
			return sp.FileSize
		}
	}
	return item.FileSize
}

func (m *Manager) run(ctx context.Context, t *Task, item capture.Item, opts Options) {
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	ctl := m.controls()[t.ID]
	if ctl == nil {
		ctl = &taskControl{item: item, opts: opts}
		m.ctl[t.ID] = ctl
	}
	ctl.cancel = cancel
	ctl.stopKind = ""
	ctl.running = true
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		ctl.running = false
		ctl.cancel = nil
		m.saveHistoryLocked()
		m.mu.Unlock()
	}()
	// failOrStop lands a ctx-cancelled task in paused/cancelled when
	// the user asked for it, instead of reporting a failure.
	failOrStop := func(err error) {
		m.mu.Lock()
		kind := ctl.stopKind
		m.mu.Unlock()
		if kind == "paused" || kind == "cancelled" {
			m.mu.Lock()
			t.Status = kind
			t.Error = ""
			m.saveHistoryLocked()
			m.mu.Unlock()
			return
		}
		m.set(t, "failed", -1, err)
	}
	release, err := m.acquireRun(ctx)
	if err != nil {
		failOrStop(fmt.Errorf("任务在排队时被取消: %w", err))
		return
	}
	defer release()
	if err := m.ValidateURL(item.MediaURL); err != nil {
		m.set(t, "failed", -1, err)
		return
	}
	dirs := m.ResolvedDirs()
	for _, d := range []string{dirs.Video, dirs.Audio, dirs.Image} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			m.set(t, "failed", -1, err)
			return
		}
	}
	base := RenderName(opts.NameTemplate, item, opts.QualityLabel, time.Now())
	// Serialize same base+URL: shared .part and output naming.
	unlock := m.lockKey(base + "|" + item.MediaURL)
	defer unlock()

	videoPath, releaseVideo := m.claimPath(filepath.Join(dirs.Video, base+".mp4"))
	defer releaseVideo()
	// .part name is bound to the URL hash, not just title+date.
	sum := sha256.Sum256([]byte(item.MediaURL))
	partPath := filepath.Join(dirs.Video, truncateFilename(base+"-"+hex.EncodeToString(sum[:6])+".part"))

	m.set(t, "downloading", 0, nil)
	progress := func(done, total int64) {
		m.mu.Lock()
		t.DownloadedBytes = done
		if total > 0 {
			t.TotalBytes = total
			t.Progress = float64(done) / float64(total)
		}
		m.mu.Unlock()
	}
	var fetchErr error
	// A leftover segment state means .part may be preallocated with
	// holes; single-connection fetch would mistake its size for a
	// continuous offset. Always finish segmented downloads segmented,
	// even if the user lowered connections before resuming.
	_, segErr := os.Stat(partPath + ".segments.json")
	if opts.Connections > 1 || segErr == nil {
		fetchErr = m.fetchSegmented(ctx, item.MediaURL, partPath, expectedSize(item), opts.Connections, progress)
	} else {
		fetchErr = m.fetch(ctx, item.MediaURL, partPath, expectedSize(item), progress)
	}
	if fetchErr != nil {
		failOrStop(fetchErr) // .part kept for resume
		return
	}
	m.set(t, "decrypting", 1, nil)
	if item.HasKey {
		if err := decrypt.RestoreFile(partPath, videoPath, item.DecodeKey); err != nil {
			m.set(t, "failed", -1, err) // .part kept, no corrupt dst (atomic)
			return
		}
		if err := decrypt.VerifyMP4(videoPath); err != nil {
			// Corrupt product must not stay on disk as if done; the .part
			// is kept so a corrected key can retry.
			os.Remove(videoPath)
			m.set(t, "failed", -1, fmt.Errorf("还原后校验失败（可能 decodeKey 与地址不匹配）: %w", err))
			return
		}
	} else {
		// Verify the .part itself before promoting it, so a corrupt
		// download stays resumable instead of becoming the product.
		if err := decrypt.VerifyMP4(partPath); err != nil {
			m.set(t, "failed", -1, fmt.Errorf("下载文件校验失败（已保留续传文件）: %w", err))
			return
		}
		if err := linkOrRename(partPath, videoPath); err != nil {
			m.set(t, "failed", -1, err)
			return
		}
	}
	// Verified: the encrypted .part and its meta are no longer needed.
	os.Remove(partPath)
	os.Remove(partPath + ".meta.json")
	os.Remove(partPath + ".segments.json")
	m.mu.Lock()
	t.OutFiles = append(t.OutFiles, videoPath)
	m.mu.Unlock()

	// Cover first: metadata embedding needs the image file, and a
	// cover failure must never fail the media task.
	coverPath := ""
	if item.CoverURL != "" && m.ValidateURL(item.CoverURL) == nil {
		cp, releaseCover := m.claimPath(filepath.Join(dirs.Image, base+".jpg"))
		coverPart := cp + ".part"
		if err := m.fetch(ctx, item.CoverURL, coverPart, 0, nil); err == nil {
			if err := linkOrRename(coverPart, cp); err == nil {
				os.Remove(coverPart + ".meta.json")
				coverPath = cp
				m.mu.Lock()
				t.OutFiles = append(t.OutFiles, cp)
				m.mu.Unlock()
			} else {
				os.Remove(coverPart)
				os.Remove(coverPart + ".meta.json")
			}
		} else {
			os.Remove(coverPart)
			os.Remove(coverPart + ".meta.json")
		}
		releaseCover()
	}
	audioPath := ""
	if t.Mode == ModeAudio || t.Mode == ModeVideoAudio {
		m.set(t, "extracting", 1, nil)
		if m.FFmpeg == nil || !m.FFmpeg.Available() {
			m.set(t, "failed", -1, fmt.Errorf("FFmpeg 不可用，无法提取音频（视频已保存）"))
			return
		}
		ap, releaseAudio := m.claimPath(filepath.Join(dirs.Audio, base+"."+opts.AudioFormat))
		err := m.FFmpeg.ExtractAudioFormat(ctx, videoPath, ap, opts.AudioFormat)
		releaseAudio()
		if err != nil {
			failOrStop(err)
			return
		}
		audioPath = ap
		m.mu.Lock()
		t.OutFiles = append(t.OutFiles, ap)
		m.mu.Unlock()
	}
	if opts.WriteMetadata && m.FFmpeg != nil && m.FFmpeg.Available() {
		// Best-effort: metadata failure warns, never loses the media.
		targets := []string{videoPath}
		if audioPath != "" {
			targets = append(targets, audioPath)
		}
		if t.Mode == ModeAudio {
			targets = []string{audioPath}
		}
		for _, target := range targets {
			if target == "" {
				continue
			}
			outcome, err := m.FFmpeg.WriteMetadata(ctx, target, item.Title, item.Author, coverPath)
			if err != nil || outcome == ffmpeg.MetadataCoverDegraded {
				m.mu.Lock()
				if err != nil {
					t.Warning = "元数据写入未完全成功: " + err.Error()
				} else {
					t.Warning = "标题/作者已写入，封面未能嵌入"
				}
				m.mu.Unlock()
			}
		}
	}
	if t.Mode == ModeAudio {
		os.Remove(videoPath)
		m.mu.Lock()
		kept := t.OutFiles[:0]
		for _, f := range t.OutFiles {
			if f != videoPath {
				kept = append(kept, f)
			}
		}
		t.OutFiles = kept
		m.mu.Unlock()
	}
	m.set(t, "done", 1, nil)
}

func linkOrRename(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return os.Remove(src)
	} else if os.IsExist(err) {
		return fmt.Errorf("输出已存在，拒绝覆盖: %s", dst)
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("输出已存在，拒绝覆盖: %s", dst)
	}
	return os.Rename(src, dst)
}

// --- resumable fetch ---

type partMeta struct {
	URL          string `json:"url"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	Total        int64  `json:"total,omitempty"`
}

func loadMeta(dest string) partMeta {
	var meta partMeta
	f, err := os.Open(dest + ".meta.json")
	if err != nil {
		return meta
	}
	defer f.Close()
	// Bounded read: a corrupt/oversized sidecar must not be slurped whole.
	if b, err := io.ReadAll(io.LimitReader(f, 64<<10)); err == nil {
		json.Unmarshal(b, &meta)
	}
	return meta
}

func saveMeta(dest string, meta partMeta) {
	b, _ := json.Marshal(meta)
	f, err := os.CreateTemp(filepath.Dir(dest), ".wcd-meta-*")
	if err != nil {
		return
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, dest+".meta.json"); err != nil {
		os.Remove(tmp)
	}
}

// parseContentRange parses "bytes start-end/total" (total may be *).
func parseContentRange(v string) (start, end, total int64, ok bool) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "bytes ") {
		return 0, 0, 0, false
	}
	rng, tot, found := strings.Cut(strings.TrimPrefix(v, "bytes "), "/")
	if !found {
		return 0, 0, 0, false
	}
	total = -1
	if tot != "*" {
		n, err := strconv.ParseInt(tot, 10, 64)
		if err != nil || n < 0 {
			return 0, 0, 0, false
		}
		total = n
	}
	if rng == "*" {
		return -1, -1, total, true
	}
	s, e, found := strings.Cut(rng, "-")
	if !found {
		return 0, 0, 0, false
	}
	var err error
	if start, err = strconv.ParseInt(s, 10, 64); err != nil || start < 0 {
		return 0, 0, 0, false
	}
	if end, err = strconv.ParseInt(e, 10, 64); err != nil || end < start {
		return 0, 0, 0, false
	}
	return start, end, total, true
}

// fetch downloads rawURL to dest (a .part path) with verified resume.
// expectedTotal>0 (from capture FileSize) must match the server total.
func (m *Manager) fetch(ctx context.Context, rawURL, dest string, expectedTotal int64, progress func(done, total int64)) error {
	if err := m.ValidateURL(rawURL); err != nil {
		return err
	}
	// At most two passes: a resume that fails validation restarts fresh.
	for pass := 0; pass < 2; pass++ {
		done, restart, err := m.fetchOnce(ctx, rawURL, dest, expectedTotal, progress)
		if err == nil && done {
			return nil
		}
		if restart && pass == 0 {
			os.Remove(dest)
			os.Remove(dest + ".meta.json")
			continue
		}
		return err
	}
	return fmt.Errorf("下载重试后仍失败")
}

// fetchOnce returns (complete, restartFromScratch, err).
func (m *Manager) fetchOnce(ctx context.Context, rawURL, dest string, expectedTotal int64, progress func(done, total int64)) (bool, bool, error) {
	var offset int64
	meta := loadMeta(dest)
	if fi, err := os.Stat(dest); err == nil {
		offset = fi.Size()
	}
	if offset > 0 && meta.URL != rawURL {
		// .part belongs to a different URL: never splice onto it.
		return false, true, fmt.Errorf("续传文件与地址不匹配，重新下载")
	}
	if expectedTotal > 0 && offset > expectedTotal {
		return false, true, fmt.Errorf("续传文件大于预期总长，重新下载")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	idle := time.AfterFunc(m.idleTimeout(), cancel)
	defer idle.Stop()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, false, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Referer", "https://channels.weixin.qq.com/")
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		if meta.ETag != "" {
			req.Header.Set("If-Range", meta.ETag)
		} else if meta.LastModified != "" {
			req.Header.Set("If-Range", meta.LastModified)
		}
	}
	client := *m.client() // copy: per-request redirect policy
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("重定向次数过多")
		}
		return m.ValidateURL(r.URL.String())
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, false, err
	}
	defer resp.Body.Close()
	idle.Reset(m.idleTimeout())

	switch resp.StatusCode {
	case http.StatusRequestedRangeNotSatisfiable:
		_, _, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
		if ok && total > 0 && offset == total && (expectedTotal == 0 || expectedTotal == total) {
			return true, false, nil // already fully downloaded
		}
		return false, true, fmt.Errorf("服务器拒绝续传范围（416），重新下载")
	case http.StatusOK, http.StatusPartialContent:
	default:
		return false, false, fmt.Errorf("下载失败 HTTP %d", resp.StatusCode)
	}

	etag := resp.Header.Get("ETag")
	lastMod := resp.Header.Get("Last-Modified")
	var total int64 = -1
	appendMode := false
	if resp.StatusCode == http.StatusPartialContent {
		if offset == 0 {
			return false, true, fmt.Errorf("未请求续传却收到 206，重新下载")
		}
		start, end, crTotal, ok := parseContentRange(resp.Header.Get("Content-Range"))
		if !ok || start != offset {
			return false, true, fmt.Errorf("206 Content-Range 与续传偏移不匹配，重新下载")
		}
		if resp.ContentLength >= 0 && end-start+1 != resp.ContentLength {
			return false, true, fmt.Errorf("206 长度与 Content-Range 不匹配，重新下载")
		}
		if meta.ETag != "" && etag != "" && meta.ETag != etag {
			return false, true, fmt.Errorf("ETag 已变化，重新下载")
		}
		if meta.Total > 0 && crTotal > 0 && meta.Total != crTotal {
			return false, true, fmt.Errorf("总长已变化，重新下载")
		}
		total = crTotal
		if total < 0 && resp.ContentLength >= 0 {
			total = offset + resp.ContentLength
		}
		appendMode = true
	} else {
		// 200: fresh body (server ignored Range / If-Range mismatch).
		offset = 0
		total = resp.ContentLength
	}
	if expectedTotal > 0 && total > 0 && total != expectedTotal {
		return false, false, fmt.Errorf("服务器总长 %d 与捕获 FileSize %d 不一致，拒绝下载", total, expectedTotal)
	}
	if total > 0 && offset > total {
		return false, true, fmt.Errorf("续传偏移超过总长，重新下载")
	}
	saveMeta(dest, partMeta{URL: rawURL, ETag: etag, LastModified: lastMod, Total: total})

	flags := os.O_CREATE | os.O_WRONLY
	if appendMode {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(dest, flags, 0o644)
	if err != nil {
		return false, false, err
	}
	done := offset
	buf := make([]byte, 256<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			idle.Reset(m.idleTimeout())
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				return false, false, werr
			}
			done += int64(n)
			if total > 0 && done > total {
				f.Close()
				return false, true, fmt.Errorf("下载字节超过声明总长，重新下载")
			}
			if expectedTotal > 0 && done > expectedTotal {
				f.Close()
				return false, false, fmt.Errorf("下载字节超过预期总长 %d，拒绝继续", expectedTotal)
			}
			if done > maxDownloadBytes {
				f.Close()
				return false, false, fmt.Errorf("下载超过安全上限 %d 字节，拒绝继续", maxDownloadBytes)
			}
			if progress != nil {
				progress(done, total)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			if ctx.Err() != nil {
				return false, false, fmt.Errorf("下载超时/取消（已保留续传文件）: %w", ctx.Err())
			}
			return false, false, rerr
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return false, false, err
	}
	if err := f.Close(); err != nil {
		return false, false, err
	}
	if total > 0 && done != total {
		return false, false, fmt.Errorf("下载不完整: %d/%d 字节（已保留续传文件）", done, total)
	}
	if expectedTotal > 0 && done != expectedTotal {
		return false, false, fmt.Errorf("下载大小 %d 与预期 %d 不一致", done, expectedTotal)
	}
	return true, false, nil
}

// --- naming ---

var windowsReserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// SafeName strips path/control/reserved characters and byte-truncates
// (UTF-8 safe) so title+author+date+ext always fits filename limits.
func SafeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			b.WriteRune(' ')
		case strings.ContainsRune(`/\:*?"<>|`, r):
			b.WriteRune('_')
		default:
			b.WriteRune(r)
		}
	}
	s = strings.Trim(b.String(), " .")
	s = truncateBytes(s, 72)
	s = strings.Trim(s, " .")
	if s == "" {
		s = "视频号视频"
	}
	if windowsReserved[strings.ToUpper(s)] {
		s += "_"
	}
	return s
}

func truncateBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// truncateFilename caps the final path component at 240 bytes.
func truncateFilename(p string) string {
	dir, base := filepath.Split(p)
	if len(base) <= 240 {
		return p
	}
	ext := filepath.Ext(base)
	if len(ext) > 16 {
		ext = truncateBytes(ext, 16)
	}
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	return filepath.Join(dir, truncateBytes(stem, 240-len(ext))+ext)
}

// uniquePath returns p or "stem (n).ext", always terminating: the stem is
// pre-truncated so candidates fit, the loop is bounded, and non-NotExist
// stat errors (e.g. ENAMETOOLONG) fall through to the next candidate /
// hash suffix instead of spinning forever.
func uniquePath(p string) string {
	return uniquePathLocked(p, nil)
}

func uniquePathLocked(p string, claimed map[string]bool) string {
	p = truncateFilename(p)
	free := func(cand string) bool {
		if claimed[cand] {
			return false
		}
		_, err := os.Stat(cand)
		return os.IsNotExist(err)
	}
	if free(p) {
		return p
	}
	ext := filepath.Ext(p)
	dir, base := filepath.Split(p)
	stem := strings.TrimSuffix(base, ext)
	for i := 2; i <= 9999; i++ {
		suffix := fmt.Sprintf(" (%d)", i)
		cand := filepath.Join(dir, truncateBytes(stem, 240-len(ext)-len(suffix))+suffix+ext)
		if free(cand) {
			return cand
		}
	}
	sum := sha256.Sum256([]byte(p + time.Now().String()))
	return filepath.Join(dir, truncateBytes(stem, 220)+"-"+hex.EncodeToString(sum[:6])+ext)
}
