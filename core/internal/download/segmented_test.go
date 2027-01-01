package download

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// segTestData is position-dependent so any spliced/misplaced interval
// shows up as a byte mismatch.
func segTestData(n int, seed uint32) []byte {
	b := make([]byte, n)
	x := seed
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x >> 24)
	}
	return b
}

type segTestServer struct {
	mu            sync.Mutex
	data          []byte
	etag          string
	rangeOK       bool
	delayPerChunk time.Duration
	cur, peak     int
	served        int64
	requests      int
	rangeReqs     int
	failFirstSeg  int // fail this many segment (non-probe) requests
	failStatus    int
	stallStart    int64 // first request at this start stalls; -1 = off
	stallDone     bool
}

func newSegTestServer(data []byte, etag string) (*segTestServer, *httptest.Server) {
	s := &segTestServer{data: data, etag: etag, rangeOK: true, stallStart: -1}
	return s, httptest.NewServer(http.HandlerFunc(s.handle))
}

func (s *segTestServer) setResource(data []byte, etag string) {
	s.mu.Lock()
	s.data, s.etag = data, etag
	s.mu.Unlock()
}

func (s *segTestServer) resetStats() {
	s.mu.Lock()
	s.served, s.requests, s.rangeReqs, s.peak = 0, 0, 0, 0
	s.mu.Unlock()
}

func (s *segTestServer) stats() (served int64, requests, rangeReqs, peak int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.served, s.requests, s.rangeReqs, s.peak
}

func (s *segTestServer) setDelay(d time.Duration) {
	s.mu.Lock()
	s.delayPerChunk = d
	s.mu.Unlock()
}

func (s *segTestServer) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	data, etag, rangeOK, delay := s.data, s.etag, s.rangeOK, s.delayPerChunk
	s.cur++
	if s.cur > s.peak {
		s.peak = s.cur
	}
	s.requests++
	rng := r.Header.Get("Range")
	if rng != "" {
		s.rangeReqs++
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.cur--
		s.mu.Unlock()
	}()

	write := func(b []byte) bool {
		for len(b) > 0 {
			chunk := b
			if len(chunk) > 64<<10 {
				chunk = chunk[:64<<10]
			}
			n, err := w.Write(chunk)
			s.mu.Lock()
			s.served += int64(n)
			s.mu.Unlock()
			if err != nil {
				return false
			}
			b = b[n:]
			if delay > 0 && len(b) > 0 {
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
					return false
				}
			}
		}
		return true
	}

	start, end := int64(0), int64(len(data))-1
	isRange := false
	if rangeOK && rng != "" {
		// If-Range mismatch: full body, like a real server.
		if ir := r.Header.Get("If-Range"); ir != "" && ir != etag {
			w.Header().Set("ETag", etag)
			write(data)
			return
		}
		spec := strings.TrimPrefix(rng, "bytes=")
		lo, hi, _ := strings.Cut(spec, "-")
		start, _ = strconv.ParseInt(lo, 10, 64)
		if hi != "" {
			end, _ = strconv.ParseInt(hi, 10, 64)
		}
		if end >= int64(len(data)) {
			end = int64(len(data)) - 1
		}
		isRange = true
	}

	if isRange && end-start+1 > 1 {
		s.mu.Lock()
		fail := s.failFirstSeg > 0
		if fail {
			s.failFirstSeg--
		}
		status := s.failStatus
		stall := s.stallStart == start && !s.stallDone
		if stall {
			s.stallDone = true
		}
		s.mu.Unlock()
		if fail {
			if status == 0 {
				status = http.StatusServiceUnavailable
			}
			w.WriteHeader(status)
			return
		}
		if stall {
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
			w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
			w.WriteHeader(http.StatusPartialContent)
			w.Write(data[start : start+100])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
	}

	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", "Wed, 01 Jan 2025 00:00:00 GMT")
	if isRange {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
		w.WriteHeader(http.StatusPartialContent)
		write(data[start : end+1])
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	write(data)
}

func segAssertFile(t *testing.T, dest string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("content mismatch: got %d bytes, want %d", len(got), len(want))
	}
}

// segCancelAt runs fetchSegmented and cancels once progress reaches at.
func segCancelAt(t *testing.T, m *Manager, url, dest string, total, at int64) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	return m.fetchSegmented(ctx, url, dest, total, 4, func(done, _ int64) {
		if done >= at {
			once.Do(cancel)
		}
	})
}

func TestSegmentedParallelDownload(t *testing.T) {
	data := segTestData(12<<20, 42)
	ts, srv := newSegTestServer(data, `"v1"`)
	defer srv.Close()
	ts.setDelay(4 * time.Millisecond)
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	m := testManager(dir)

	var mu sync.Mutex
	var reports []int64
	err := m.fetchSegmented(context.Background(), srv.URL+"/v.mp4", dest, int64(len(data)), 4,
		func(done, total int64) {
			if total != int64(len(data)) {
				t.Errorf("progress total=%d", total)
			}
			mu.Lock()
			reports = append(reports, done)
			mu.Unlock()
		})
	if err != nil {
		t.Fatal(err)
	}
	segAssertFile(t, dest, data)
	_, _, _, peak := ts.stats()
	if peak < 3 {
		t.Fatalf("peak concurrency %d, want >=3", peak)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reports) == 0 || reports[len(reports)-1] != int64(len(data)) {
		t.Fatalf("final progress reports=%v", reports)
	}
	for i := 1; i < len(reports); i++ {
		if reports[i] < reports[i-1] {
			t.Fatalf("progress went backwards: %v", reports)
		}
	}
	if _, err := os.Stat(segStatePath(dest)); !os.IsNotExist(err) {
		t.Fatal("segments state must be removed on success")
	}
	meta := loadMeta(dest)
	if meta.Total != int64(len(data)) || meta.ETag != `"v1"` || meta.URL != srv.URL+"/v.mp4" {
		t.Fatalf("meta.json not fetch-compatible: %+v", meta)
	}
}

func TestSegmentedCancelResume(t *testing.T) {
	data := segTestData(12<<20, 7)
	ts, srv := newSegTestServer(data, `"v1"`)
	defer srv.Close()
	ts.setDelay(3 * time.Millisecond)
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	m := testManager(dir)
	url := srv.URL + "/v.mp4"

	err := segCancelAt(t, m, url, dest, int64(len(data)), 4<<20)
	if err == nil {
		t.Fatal("cancelled download must return an error")
	}
	st, exists, valid := segLoadState(dest)
	if !exists || !valid {
		t.Fatal("segments state must survive cancellation")
	}
	doneBefore := segDoneBytes(st.Done)
	if doneBefore == 0 {
		t.Fatal("no intervals committed before cancel")
	}
	if fi, serr := os.Stat(dest); serr != nil || fi.Size() != int64(len(data)) {
		t.Fatalf(".part must be kept pre-sized, stat=%v err=%v", fi, serr)
	}

	ts.setDelay(0)
	ts.resetStats()
	if err := m.fetchSegmented(context.Background(), url, dest, int64(len(data)), 4, nil); err != nil {
		t.Fatal(err)
	}
	segAssertFile(t, dest, data)
	served, _, _, _ := ts.stats()
	// Second run: 1-byte probe + exactly the missing intervals.
	if served > int64(len(data))-doneBefore+1 {
		t.Fatalf("resume served %d bytes, missing was %d (done before %d)",
			served, int64(len(data))-doneBefore, doneBefore)
	}
	if served >= int64(len(data)) {
		t.Fatalf("resume traffic %d not below whole file %d", served, len(data))
	}
}

func TestSegmentedETagChangeRedownloads(t *testing.T) {
	dataA := segTestData(12<<20, 11)
	dataB := segTestData(12<<20, 99)
	ts, srv := newSegTestServer(dataA, `"v1"`)
	defer srv.Close()
	ts.setDelay(3 * time.Millisecond)
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	m := testManager(dir)
	url := srv.URL + "/v.mp4"

	if err := segCancelAt(t, m, url, dest, int64(len(dataA)), 4<<20); err == nil {
		t.Fatal("cancelled download must return an error")
	}
	// Resource replaced under the same URL/size: old intervals must be
	// discarded wholesale, never spliced with the new version.
	ts.setResource(dataB, `"v2"`)
	ts.setDelay(0)
	ts.resetStats()
	if err := m.fetchSegmented(context.Background(), url, dest, int64(len(dataB)), 4, nil); err != nil {
		t.Fatal(err)
	}
	segAssertFile(t, dest, dataB)
	served, _, _, _ := ts.stats()
	if served < int64(len(dataB)) {
		t.Fatalf("ETag change must re-download whole file, served %d of %d", served, len(dataB))
	}
}

func TestSegmentedNoRangeFallback(t *testing.T) {
	data := segTestData(9<<20, 5)
	ts, srv := newSegTestServer(data, `"v1"`)
	defer srv.Close()
	ts.mu.Lock()
	ts.rangeOK = false
	ts.mu.Unlock()
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	m := testManager(dir)
	if err := m.fetchSegmented(context.Background(), srv.URL+"/v.mp4", dest, int64(len(data)), 4, nil); err != nil {
		t.Fatal(err)
	}
	segAssertFile(t, dest, data)
	if _, err := os.Stat(segStatePath(dest)); !os.IsNotExist(err) {
		t.Fatal("fallback must not leave segments state")
	}
	_, requests, _, _ := ts.stats()
	if requests != 2 { // probe + single-connection fetch
		t.Fatalf("requests=%d, want probe+fetch=2", requests)
	}
}

func TestSegmentedSmallFileFallback(t *testing.T) {
	data := segTestData(1<<20, 5)
	ts, srv := newSegTestServer(data, `"v1"`)
	defer srv.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	m := testManager(dir)
	if err := m.fetchSegmented(context.Background(), srv.URL+"/v.mp4", dest, int64(len(data)), 4, nil); err != nil {
		t.Fatal(err)
	}
	segAssertFile(t, dest, data)
	if _, err := os.Stat(segStatePath(dest)); !os.IsNotExist(err) {
		t.Fatal("small-file fallback must not leave segments state")
	}
	_, requests, rangeReqs, _ := ts.stats()
	if requests != 2 || rangeReqs != 1 { // probe (Range) + fetch (no Range)
		t.Fatalf("requests=%d rangeReqs=%d, want 2/1", requests, rangeReqs)
	}
}

func TestSegmentedTransientRetry(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			data := segTestData(9<<20, 3)
			ts, srv := newSegTestServer(data, `"v1"`)
			defer srv.Close()
			ts.mu.Lock()
			ts.failFirstSeg = 3
			ts.failStatus = status
			ts.mu.Unlock()
			dir := t.TempDir()
			dest := filepath.Join(dir, "x.part")
			m := testManager(dir)
			if err := m.fetchSegmented(context.Background(), srv.URL+"/v.mp4", dest, int64(len(data)), 4, nil); err != nil {
				t.Fatal(err)
			}
			segAssertFile(t, dest, data)
		})
	}
}

func TestSegmentedStallRetry(t *testing.T) {
	data := segTestData(9<<20, 3)
	ts, srv := newSegTestServer(data, `"v1"`)
	defer srv.Close()
	ts.mu.Lock()
	ts.stallStart = 0 // first segment hangs after 100 bytes
	ts.mu.Unlock()
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	m := testManager(dir)
	m.IdleTimeout = 300 * time.Millisecond
	start := time.Now()
	if err := m.fetchSegmented(context.Background(), srv.URL+"/v.mp4", dest, int64(len(data)), 4, nil); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("stall retry too slow")
	}
	segAssertFile(t, dest, data)
}

func TestSegmentedAdoptsSingleFetchPrefix(t *testing.T) {
	data := segTestData(9<<20, 21)
	ts, srv := newSegTestServer(data, `"v1"`)
	defer srv.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	url := srv.URL + "/v.mp4"
	// Prefix left by the single-connection fetch, bound by meta.json.
	os.WriteFile(dest, data[:3<<20], 0o644)
	saveMeta(dest, partMeta{URL: url, ETag: `"v1"`, Total: int64(len(data))})
	m := testManager(dir)
	if err := m.fetchSegmented(context.Background(), url, dest, int64(len(data)), 4, nil); err != nil {
		t.Fatal(err)
	}
	segAssertFile(t, dest, data)
	served, _, _, _ := ts.stats()
	if served > int64(len(data))-(3<<20)+1 {
		t.Fatalf("prefix not adopted: served %d", served)
	}
}

func TestSegmentedExpectedMismatch(t *testing.T) {
	data := segTestData(9<<20, 21)
	_, srv := newSegTestServer(data, `"v1"`)
	defer srv.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.part")
	m := testManager(dir)
	if err := m.fetchSegmented(context.Background(), srv.URL+"/v.mp4", dest, int64(len(data)+1), 4, nil); err == nil {
		t.Fatal("expectedTotal mismatch must fail")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("mismatch must not create the .part")
	}
}
