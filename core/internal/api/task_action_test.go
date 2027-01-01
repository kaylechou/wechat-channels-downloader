package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"wcd/internal/capture"
)

func TestTaskActionsAndCaptureDelete(t *testing.T) {
	s, h := newTestServer(t)
	s.Store.Add([]capture.Item{{ID: "cap1", Title: "标题", Author: "作者",
		MediaURL: "https://finder.video.qq.com/v.mp4", CoverURL: "https://mmbiz.qpic.cn/c.jpg"}})

	// Unknown task action -> 404; unknown capture delete -> 404.
	if code, _ := doReq(t, h, "POST", "/api/tasks/t99/pause", ""); code != http.StatusNotFound {
		t.Fatalf("pause unknown code=%d", code)
	}
	if code, _ := doReq(t, h, "DELETE", "/api/captures/nope", ""); code != http.StatusNotFound {
		t.Fatalf("delete unknown capture code=%d", code)
	}
	// Bad audio_format rejected before enqueue.
	if code, out := doReq(t, h, "POST", "/api/download",
		`{"capture_id":"cap1","mode":"audio","audio_format":"ogg"}`); code != http.StatusBadRequest {
		t.Fatalf("bad format code=%d out=%v", code, out)
	}
	if code, _ := doReq(t, h, "POST", "/api/download",
		`{"capture_id":"cap1","connections":99}`); code != http.StatusBadRequest {
		t.Fatalf("bad connections code=%d", code)
	}
	// Delete capture works and list empties.
	if code, out := doReq(t, h, "DELETE", "/api/captures/cap1", ""); code != http.StatusOK || out["deleted"] != true {
		t.Fatalf("delete capture code=%d out=%v", code, out)
	}
	if code, out := doReq(t, h, "GET", "/api/captures", ""); code != http.StatusOK {
		t.Fatalf("captures code=%d out=%v", code, out)
	} else if items, _ := out["items"].([]any); len(items) != 0 {
		t.Fatalf("captures after delete=%v", items)
	}
	// No token on task action -> 401 (wrap guards actions too).
	r := httptest.NewRequest("POST", "/api/tasks/t1/pause", nil)
	r.Host = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no-token task action code=%d", rec.Code)
	}
}
