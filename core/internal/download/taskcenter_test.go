package download

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wcd/internal/capture"
)

func waitStatus(t *testing.T, m *Manager, id string, want ...string) Task {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, task := range m.Tasks() {
			if task.ID != id {
				continue
			}
			for _, w := range want {
				if task.Status == w {
					return task
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("task %s never reached %v; tasks=%+v", id, want, m.Tasks())
	return Task{}
}

// slowServer serves body in drips so pause can land mid-transfer, and
// honours Range for resume.
func slowServer(body []byte, drip time.Duration) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := int64(0)
		if rng := r.Header.Get("Range"); rng != "" {
			fmt.Sscanf(rng, "bytes=%d-", &start)
		}
		if start >= int64(len(body)) {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(body)))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		chunk := body[start:]
		w.Header().Set("ETag", `"v1"`)
		if start > 0 {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(body)-1, len(body)))
			w.WriteHeader(http.StatusPartialContent)
		}
		fl, _ := w.(http.Flusher)
		for len(chunk) > 0 {
			n := 4096
			if n > len(chunk) {
				n = len(chunk)
			}
			if _, err := w.Write(chunk[:n]); err != nil {
				return
			}
			chunk = chunk[n:]
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(drip):
			}
		}
	}))
}

func TestPauseResumeAndHistory(t *testing.T) {
	body := mp4Bytes(256 << 10)
	srv := slowServer(body, 30*time.Millisecond)
	defer srv.Close()
	dir := t.TempDir()
	hist := filepath.Join(t.TempDir(), "history.json")
	m := testManager(dir)
	if err := m.SetHistoryPath(hist); err != nil {
		t.Fatal(err)
	}
	item := capture.Item{ID: "c1", Title: "暂停测试", Author: "作者", MediaURL: srv.URL + "/v.mp4", FileSize: int64(len(body))}
	task := m.Enqueue(context.Background(), item, ModeVideo)
	waitStatus(t, m, task.ID, "downloading")
	// Let some bytes land, then pause.
	time.Sleep(150 * time.Millisecond)
	if err := m.Pause(task.ID); err != nil {
		t.Fatal(err)
	}
	paused := waitStatus(t, m, task.ID, "paused")
	if paused.DownloadedBytes <= 0 || paused.DownloadedBytes >= int64(len(body)) {
		t.Fatalf("paused bytes=%d total=%d", paused.DownloadedBytes, len(body))
	}
	// History file exists, 0600, and a fresh manager restores paused.
	// Windows has no Unix mode bits (Go reports 0666 for writable
	// files), so the exact-perm assertion only applies off Windows.
	fi, err := os.Stat(hist)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("history perm=%v want 0600", fi.Mode().Perm())
	}
	m2 := testManager(dir)
	if err := m2.SetHistoryPath(hist); err != nil {
		t.Fatal(err)
	}
	restored := waitStatus(t, m2, task.ID, "paused")
	if restored.Title != "暂停测试" {
		t.Fatalf("restored=%+v", restored)
	}
	if err := m2.Resume(task.ID); err != nil {
		t.Fatal(err)
	}
	done := waitStatus(t, m2, task.ID, "done")
	if len(done.OutFiles) == 0 {
		t.Fatalf("done without outputs: %+v", done)
	}
	got, err := os.ReadFile(done.OutFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(body) {
		t.Fatalf("output size %d want %d", len(got), len(body))
	}
	// Delete record after done.
	if err := m2.Delete(task.ID); err != nil {
		t.Fatal(err)
	}
	if len(m2.Tasks()) != 0 {
		t.Fatalf("tasks after delete=%v", m2.Tasks())
	}
}

func TestCancelThenRetry(t *testing.T) {
	body := mp4Bytes(128 << 10)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// First attempts fail, retry succeeds via slowServer logic inline.
		if hits.Load() < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Write(body)
	}))
	defer srv.Close()
	m := testManager(t.TempDir())
	item := capture.Item{ID: "c2", Title: "重试", MediaURL: srv.URL + "/v.mp4", FileSize: int64(len(body))}
	task := m.Enqueue(context.Background(), item, ModeVideo)
	waitStatus(t, m, task.ID, "failed")
	if err := m.Retry(task.ID); err != nil {
		t.Fatal(err)
	}
	// hits: fail(1) retry fail(2) -> failed again, retry -> success(3)
	waitStatus(t, m, task.ID, "failed", "done")
	if err := m.Retry(task.ID); err == nil {
		waitStatus(t, m, task.ID, "done")
	}
	// Cancel a terminal task errors honestly.
	if err := m.Cancel(task.ID); err == nil {
		t.Fatal("cancel done task should error")
	}
	if err := m.Pause("nope"); err == nil {
		t.Fatal("pause unknown should error")
	}
}

func TestRenderName(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	item := capture.Item{Title: "标题/一", Author: ""}
	if got := RenderName("", item, "", now); got != "标题_一-20270102" {
		t.Fatalf("default=%q", got)
	}
	item.Author = "作者"
	if got := RenderName("{date}_{author}_{title}_{quality}", item, "720p", now); got != "20270102_作者_标题_一_720p" {
		t.Fatalf("template=%q", got)
	}
	if got := RenderName("{quality}-{title}", item, "", now); strings.HasPrefix(got, "-") {
		t.Fatalf("empty quality left separator: %q", got)
	}
}
