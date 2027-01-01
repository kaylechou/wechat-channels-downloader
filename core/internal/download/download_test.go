package download

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wcd/internal/capture"
)

func testManager(dir string) *Manager {
	m := NewManager(dir, nil)
	m.Client = &http.Client{}
	m.AllowedHosts = []string{"127.0.0.1"}
	m.allowInsecureHTTP = true
	return m
}

func mp4Bytes(payload int) []byte {
	box := func(typ string, body []byte) []byte {
		b := make([]byte, 8+len(body))
		binary.BigEndian.PutUint32(b, uint32(len(b)))
		copy(b[4:8], typ)
		copy(b[8:], body)
		return b
	}
	out := box("ftyp", []byte("isom\x00\x00\x00\x00isomiso2"))
	out = append(out, box("mdat", bytes.Repeat([]byte{7}, payload))...)
	out = append(out, box("moov", []byte{1, 2, 3, 4})...)
	return out
}

func TestValidateURL(t *testing.T) {
	m := NewManager(t.TempDir(), nil)
	for _, u := range []string{
		"https://finder.video.qq.com/v.mp4",
		"https://x.video.qq.com/v.mp4",
		"https://mmbiz.qpic.cn/cover.jpg",
	} {
		if err := m.ValidateURL(u); err != nil {
			t.Errorf("%s should pass: %v", u, err)
		}
	}
	for _, u := range []string{
		"http://finder.video.qq.com/v.mp4",
		"https://evil.com/v.mp4",
		"https://finder.video.qq.com.evil.com/v.mp4",
		"https://127.0.0.1/v.mp4",
		"https://user:pass@finder.video.qq.com/v.mp4",
		"https://finder.video.qq.com:8443/v.mp4",
		"file:///etc/passwd",
		"",
	} {
		if err := m.ValidateURL(u); err == nil {
			t.Errorf("%s must be rejected", u)
		}
	}
}

func TestFetchResumeVerified(t *testing.T) {
	full := mp4Bytes(1000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != fmt.Sprintf("bytes=%d-", len(full)/2) {
			t.Errorf("Range=%q", r.Header.Get("Range"))
		}
		if r.Header.Get("If-Range") != `"v1"` {
			t.Errorf("If-Range=%q", r.Header.Get("If-Range"))
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", len(full)/2, len(full)-1, len(full)))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(full[len(full)/2:])
	}))
	defer srv.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	os.WriteFile(dest, full[:len(full)/2], 0o644)
	saveMeta(dest, partMeta{URL: srv.URL + "/v.mp4", ETag: `"v1"`, Total: int64(len(full))})
	m := testManager(dir)
	if err := m.fetch(context.Background(), srv.URL+"/v.mp4", dest, int64(len(full)), nil); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, full) {
		t.Fatal("resumed file mismatch")
	}
}

// A lying 206 (wrong offset / changed ETag) must restart, never splice.
func TestFetchSplicePrevention(t *testing.T) {
	full := mp4Bytes(800)
	for _, mode := range []string{"wrong-range", "etag-change", "wrong-total"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Header.Get("Range") != "" {
					switch mode {
					case "wrong-range":
						w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(full)-1, len(full)))
					case "etag-change":
						w.Header().Set("ETag", `"v2"`)
						w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", len(full)/2, len(full)-1, len(full)))
					case "wrong-total":
						w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", len(full)/2, len(full)-1, len(full)+999))
					}
					w.WriteHeader(http.StatusPartialContent)
					w.Write(full[len(full)/2:])
					return
				}
				w.Header().Set("ETag", `"v2"`)
				w.Write(full)
			}))
			defer srv.Close()
			dir := t.TempDir()
			dest := filepath.Join(dir, "x.part")
			os.WriteFile(dest, bytes.Repeat([]byte{0xEE}, len(full)/2), 0o644)
			saveMeta(dest, partMeta{URL: srv.URL + "/v.mp4", ETag: `"v1"`, Total: int64(len(full))})
			m := testManager(dir)
			if err := m.fetch(context.Background(), srv.URL+"/v.mp4", dest, 0, nil); err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(dest)
			if !bytes.Equal(got, full) {
				t.Fatalf("spliced/corrupt result len=%d calls=%d", len(got), calls)
			}
		})
	}
}

func TestFetch416(t *testing.T) {
	full := mp4Bytes(500)
	// Already complete: 416 with offset==total is success.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(full)))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
	}))
	defer srv.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	os.WriteFile(dest, full, 0o644)
	saveMeta(dest, partMeta{URL: srv.URL + "/v.mp4", Total: int64(len(full))})
	m := testManager(dir)
	if err := m.fetch(context.Background(), srv.URL+"/v.mp4", dest, int64(len(full)), nil); err != nil {
		t.Fatalf("416 complete must succeed: %v", err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, full) {
		t.Fatal("416 complete altered file")
	}

	// Offset beyond total: restart fresh instead of looping.
	calls := 0
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Range") != "" {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(full)))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		w.Write(full)
	}))
	defer srv2.Close()
	dest2 := filepath.Join(dir, "y.part")
	os.WriteFile(dest2, bytes.Repeat([]byte{1}, len(full)+100), 0o644)
	saveMeta(dest2, partMeta{URL: srv2.URL + "/v.mp4", Total: int64(len(full))})
	if err := m.fetch(context.Background(), srv2.URL+"/v.mp4", dest2, 0, nil); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(dest2)
	if !bytes.Equal(got, full) || calls != 2 {
		t.Fatalf("416 restart failed len=%d calls=%d", len(got), calls)
	}
}

func TestFetchPartBelongsToOtherURLAndExpectedMismatch(t *testing.T) {
	full := mp4Bytes(300)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(full)
	}))
	defer srv.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	os.WriteFile(dest, []byte("OLD-OTHER-VIDEO"), 0o644)
	saveMeta(dest, partMeta{URL: srv.URL + "/other.mp4", Total: 15})
	m := testManager(dir)
	if err := m.fetch(context.Background(), srv.URL+"/v.mp4", dest, 0, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, full) {
		t.Fatal("other-URL part was spliced")
	}
	// Expected total mismatch is an error, not a done.
	dest2 := filepath.Join(dir, "z.part")
	if err := m.fetch(context.Background(), srv.URL+"/v.mp4", dest2, int64(len(full)+1), nil); err == nil {
		t.Fatal("FileSize mismatch must fail")
	}
}

func TestFetchIdleTimeoutKeepsPart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000")
		w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	m := testManager(dir)
	m.IdleTimeout = 300 * time.Millisecond
	start := time.Now()
	err := m.fetch(context.Background(), srv.URL+"/v.mp4", dest, 0, nil)
	if err == nil {
		t.Fatal("stalled download must time out")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("idle timeout too slow")
	}
	if fi, serr := os.Stat(dest); serr != nil || fi.Size() == 0 {
		t.Fatal("partial .part must be kept for resume")
	}
}

func TestUniquePathLongNameTerminates(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("长标题测试", 100) + "\x00尾随点..."
	base := SafeName(long) + "-" + SafeName(strings.Repeat("作者", 100)) + "-20270101"
	p := filepath.Join(dir, base+".mp4")
	got := uniquePath(p)
	if len(filepath.Base(got)) > 240 {
		t.Fatalf("candidate too long: %d bytes", len(filepath.Base(got)))
	}
	// Even a raw over-long path must terminate with a fittable candidate.
	raw := filepath.Join(dir, strings.Repeat("a", 400)+".mp4")
	got = uniquePath(raw)
	if len(filepath.Base(got)) > 240 {
		t.Fatalf("raw candidate too long: %d", len(filepath.Base(got)))
	}
	os.WriteFile(got, []byte("x"), 0o644)
	got2 := uniquePath(raw)
	if got2 == got || len(filepath.Base(got2)) > 240 {
		t.Fatalf("collision candidate bad: %s", got2)
	}
	if SafeName("CON") == "CON" || SafeName("a/b\\c:d") != "a_b_c_d" {
		t.Fatal("SafeName reserved/separator handling broken")
	}
}

func waitTask(t *testing.T, m *Manager, id string) Task {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, cur := range m.Tasks() {
			if cur.ID == id && (cur.Status == "done" || cur.Status == "failed") {
				return cur
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("task did not finish")
	return Task{}
}

func TestRunVerifyFailureKeepsPartNoProduct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(bytes.Repeat([]byte{0xAB}, 4096)) // not an MP4 after decrypt
	}))
	defer srv.Close()
	dir := t.TempDir()
	m := testManager(dir)
	item := capture.Item{Title: "坏视频", MediaURL: srv.URL + "/v.mp4", DecodeKey: 42, HasKey: true}
	task := waitTask(t, m, m.Enqueue(context.Background(), item, ModeVideo).ID)
	if task.Status != "failed" {
		t.Fatalf("status=%s err=%s", task.Status, task.Error)
	}
	entries, _ := os.ReadDir(dir)
	var parts, mp4s int
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".part") {
			parts++
		}
		if strings.HasSuffix(e.Name(), ".mp4") {
			mp4s++
		}
	}
	if mp4s != 0 {
		t.Fatal("corrupt product left on disk")
	}
	if parts != 1 {
		t.Fatalf("resumable .part must be kept, entries=%v", entries)
	}
}

func TestRunConcurrentSameName(t *testing.T) {
	full := mp4Bytes(2000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.Write(full)
	}))
	defer srv.Close()
	dir := t.TempDir()
	m := testManager(dir)
	item := capture.Item{Title: "同名视频", Author: "作者", MediaURL: srv.URL + "/v.mp4"}
	t1 := m.Enqueue(context.Background(), item, ModeVideo)
	t2 := m.Enqueue(context.Background(), item, ModeVideo)
	r1 := waitTask(t, m, t1.ID)
	r2 := waitTask(t, m, t2.ID)
	if r1.Status != "done" || r2.Status != "done" {
		t.Fatalf("r1=%+v r2=%+v", r1, r2)
	}
	if len(r1.OutFiles) != 1 || len(r2.OutFiles) != 1 || r1.OutFiles[0] == r2.OutFiles[0] {
		t.Fatalf("concurrent outputs collide: %v vs %v", r1.OutFiles, r2.OutFiles)
	}
	for _, p := range []string{r1.OutFiles[0], r2.OutFiles[0]} {
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, full) {
			t.Fatalf("output %s bad: %v", p, err)
		}
	}
}

// L-03: keyLock entries are removed when the last user releases, waiters
// keep the entry alive, and same-key critical sections never overlap.
func TestLockKeyCleanupAndSerialization(t *testing.T) {
	m := NewManager(t.TempDir(), nil)
	unlock := m.lockKey("a")
	unlock()
	unlock() // idempotent
	m.keyMu.Lock()
	n := len(m.keyLock)
	m.keyMu.Unlock()
	if n != 0 {
		t.Fatalf("keyLock not cleaned after release: %d entries", n)
	}

	var mu sync.Mutex
	inside, maxInside := 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := "shared"
			if i%4 == 3 {
				key = fmt.Sprintf("solo-%d", i)
			}
			unlock := m.lockKey(key)
			if key == "shared" {
				mu.Lock()
				inside++
				if inside > maxInside {
					maxInside = inside
				}
				mu.Unlock()
				time.Sleep(2 * time.Millisecond)
				mu.Lock()
				inside--
				mu.Unlock()
			}
			unlock()
		}(i)
	}
	wg.Wait()
	if maxInside != 1 {
		t.Fatalf("same-key sections overlapped: maxInside=%d", maxInside)
	}
	m.keyMu.Lock()
	n = len(m.keyLock)
	m.keyMu.Unlock()
	if n != 0 {
		t.Fatalf("keyLock leaked entries after concurrent use: %d", n)
	}
}

// Concurrency cap: at most MaxConcurrent transfers run at once.
func TestMaxConcurrentCap(t *testing.T) {
	full := mp4Bytes(200)
	var mu sync.Mutex
	cur, peak := 0, 0
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cur++
		if cur > peak {
			peak = cur
		}
		mu.Unlock()
		<-release
		mu.Lock()
		cur--
		mu.Unlock()
		w.Write(full)
	}))
	defer srv.Close()
	m := testManager(t.TempDir())
	m.MaxConcurrent = 2
	var ids []string
	for i := 0; i < 5; i++ {
		item := capture.Item{Title: fmt.Sprintf("视频%d", i), MediaURL: srv.URL + "/v.mp4"}
		ids = append(ids, m.Enqueue(context.Background(), item, ModeVideo).ID)
	}
	// Let the first wave reach the handler, then release everyone.
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	p := peak
	mu.Unlock()
	if p > 2 {
		t.Fatalf("peak concurrent transfers %d exceeds cap 2", p)
	}
	close(release)
	for _, id := range ids {
		if task := waitTask(t, m, id); task.Status != "done" {
			t.Fatalf("task %s status=%s err=%s", id, task.Status, task.Error)
		}
	}
}
