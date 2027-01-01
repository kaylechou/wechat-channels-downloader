package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Contract: every response dual-writes the unified envelope
// {ok,code,message,data,request_id} and the legacy fields Qt parses.
func TestEnvelopeDualWrite(t *testing.T) {
	_, h := newTestServer(t)

	code, out := doReq(t, h, "GET", "/api/health", "")
	if code != 200 || out["ok"] != true || out["code"] != CodeOK {
		t.Fatalf("health envelope: %d %+v", code, out)
	}
	if out["request_id"] == "" || out["request_id"] == nil {
		t.Fatalf("request_id missing: %+v", out)
	}
	data, isMap := out["data"].(map[string]any)
	if !isMap || data["version"] != Version {
		t.Fatalf("data must carry payload: %+v", out["data"])
	}
	if out["version"] != Version {
		t.Fatal("legacy top-level version must be preserved")
	}

	// Error: legacy error string + stable code + message mirror.
	code, out = doReq(t, h, "POST", "/api/download", `{"capture_id":"nope"}`)
	if code != 404 || out["ok"] != false || out["code"] != CodeNotFound {
		t.Fatalf("error envelope: %d %+v", code, out)
	}
	if out["error"] == "" || out["message"] != out["error"] {
		t.Fatalf("message must mirror legacy error: %+v", out)
	}

	// Struct-shaped legacy response (detect) gains the envelope
	// without losing its own fields.
	code, out = doReq(t, h, "GET", "/api/detect", "")
	if code != 200 || out["ok"] != true || out["code"] != CodeOK || out["os"] == nil {
		t.Fatalf("detect envelope: %d %+v", code, out)
	}
	if out["runtime_phase"] == nil && out["proxy_running"] == nil {
		t.Fatalf("detect legacy fields lost: %+v", out)
	}
}

// Origin guard: browsers send Origin on writes, Qt sends none. Any
// Origin on a write is refused even with a valid token; cross-site
// fetches are refused for reads too; loopback Origin reads pass.
func TestOriginGuard(t *testing.T) {
	_, h := newTestServer(t)
	do := func(method, path, origin, fetchSite string) int {
		var r *http.Request
		if method == "POST" {
			r = httptest.NewRequest(method, path, strings.NewReader("{}"))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("X-Token", "test-token-123456")
		r.Host = "127.0.0.1:12345"
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if fetchSite != "" {
			r.Header.Set("Sec-Fetch-Site", fetchSite)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		if w.Code == 403 && out["code"] != CodeForbiddenOrigin {
			t.Fatalf("%s %s origin=%q: code=%v want FORBIDDEN_ORIGIN", method, path, origin, out["code"])
		}
		return w.Code
	}
	if c := do("POST", "/api/proxy/stop", "https://evil.example", ""); c != 403 {
		t.Fatalf("cross-origin write: %d want 403", c)
	}
	if c := do("POST", "/api/proxy/stop", "http://127.0.0.1:9999", ""); c != 403 {
		t.Fatalf("loopback-origin write must still be refused (Qt sends no Origin): %d", c)
	}
	if c := do("POST", "/api/proxy/stop", "", "cross-site"); c != 403 {
		t.Fatalf("cross-site fetch write: %d want 403", c)
	}
	if c := do("GET", "/api/captures", "https://evil.example", ""); c != 403 {
		t.Fatalf("cross-origin read: %d want 403", c)
	}
	if c := do("GET", "/api/captures", "http://localhost:5173", ""); c != 200 {
		t.Fatalf("loopback-origin read: %d want 200", c)
	}
	if c := do("POST", "/api/proxy/stop", "", ""); c != 200 {
		t.Fatalf("native client write (no Origin): %d want 200", c)
	}
}

// Inflight cap: with the single slot held, the next non-health request
// fails fast 503 CONCURRENCY_LIMIT; health stays available.
func TestInflightCap(t *testing.T) {
	s, h := newTestServer(t)
	s.MaxInflight = 1
	release, ok := s.limiter().TryAcquire()
	if !ok {
		t.Fatal("first slot must be free")
	}
	defer release()
	code, out := doReq(t, h, "GET", "/api/captures", "")
	if code != 503 || out["code"] != CodeConcurrencyLimit {
		t.Fatalf("over-cap request: %d %+v", code, out)
	}
	code, _ = doReq(t, h, "GET", "/api/health", "")
	if code != 200 {
		t.Fatalf("health must stay available at cap: %d", code)
	}
}

// State snapshot exposes the transaction phase for the UI.
func TestStateSnapshotRuntimePhase(t *testing.T) {
	_, h := newTestServer(t)
	code, out := doReq(t, h, "POST", "/api/proxy/start", "{}")
	if code != 200 {
		t.Fatalf("start: %d %+v", code, out)
	}
	if out["runtime_phase"] == nil {
		t.Fatalf("runtime_phase missing from state: %+v", out)
	}
	code, out = doReq(t, h, "POST", "/api/proxy/stop", "{}")
	if code != 200 || out["runtime_residue"] != false {
		t.Fatalf("stop must clear residue: %d %+v", code, out)
	}
}
