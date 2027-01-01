package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Install must refuse paths outside the updates dir (no arbitrary exe
// launch through the loopback API) and missing files inside it.
func TestUpdateInstallPathGuard(t *testing.T) {
	s, h := newTestServer(t)
	outside := filepath.Join(filepath.Dir(s.CADir), "evil.exe")
	if err := os.WriteFile(outside, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, out := doReq(t, h, "POST", "/api/update/install",
		`{"path":`+jsonStr(outside)+`}`)
	if code != 400 || out["ok"] != false {
		t.Fatalf("outside path: code=%d out=%v", code, out)
	}
	missing := filepath.Join(s.dataDir(), "updates", "WCD-Setup-9.9.9.exe")
	code, out = doReq(t, h, "POST", "/api/update/install",
		`{"path":`+jsonStr(missing)+`}`)
	if code != 404 || out["ok"] != false {
		t.Fatalf("missing installer: code=%d out=%v", code, out)
	}
	// Traversal spelling of an outside path is still outside.
	trav := filepath.Join(s.dataDir(), "updates", "..", "evil.exe")
	code, _ = doReq(t, h, "POST", "/api/update/install",
		`{"path":`+jsonStr(trav)+`}`)
	if code != 400 {
		t.Fatalf("traversal path: code=%d", code)
	}
}

func TestRepairRestoreWithoutRecord(t *testing.T) {
	_, h := newTestServer(t)
	code, out := doReq(t, h, "POST", "/api/repair/restore", `{}`)
	if code != 404 || out["ok"] != false {
		t.Fatalf("restore without record: code=%d out=%v", code, out)
	}
}

func jsonStr(s string) string {
	return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"`
}
