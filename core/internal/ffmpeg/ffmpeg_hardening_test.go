package ffmpeg

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExtractAudioRefusesSameAndOverwrite(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.mp4")
	os.WriteFile(in, []byte("fake"), 0o644)
	tool := &Tool{Path: filepath.Join(dir, "no-such-ffmpeg")}
	if err := tool.ExtractAudio(context.Background(), in, in); err == nil {
		t.Fatal("in==out must be refused")
	}
	out := filepath.Join(dir, "out.m4a")
	os.WriteFile(out, []byte("keep"), 0o644)
	if err := tool.ExtractAudio(context.Background(), in, out); err == nil {
		t.Fatal("existing out must be refused")
	}
	if b, _ := os.ReadFile(out); string(b) != "keep" {
		t.Fatal("out overwritten")
	}
	if err := tool.ExtractAudio(context.Background(), filepath.Join(dir, "missing.mp4"), filepath.Join(dir, "x.m4a")); err == nil {
		t.Fatal("missing input must error")
	}
}

func TestUpdateValidation(t *testing.T) {
	ctx := context.Background()
	for _, u := range []string{"http://example.com/m.json", "https://127.0.0.1/m.json", "file:///etc/passwd", ""} {
		// 127.0.0.1 is https but the safe dialer must refuse it; either
		// way CheckUpdate must error, never succeed.
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := CheckUpdate(cctx, u)
		cancel()
		if err == nil {
			t.Errorf("manifest %q must be refused", u)
		}
	}
	bad := []*UpdateInfo{
		nil,
		{Version: "", URL: "https://example.com/f", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Version: "1", URL: "http://example.com/f", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Version: "1", URL: "https://example.com/f", SHA256: "xyz"},
		{Version: "1", URL: "https://example.com/f", SHA256: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
	}
	for i, info := range bad {
		if err := ApplyUpdate(ctx, info, filepath.Join(t.TempDir(), "ffmpeg")); err == nil {
			t.Errorf("bad update info %d must be refused", i)
		}
	}
}

func TestVersionTimeout(t *testing.T) {
	// A binary that sleeps forever must be killed by the cap. Use a shell
	// script as the "ffmpeg" binary.
	dir := t.TempDir()
	script := filepath.Join(dir, "ffmpeg")
	os.WriteFile(script, []byte("#!/bin/sh\nsleep 30\n"), 0o755)
	tool := &Tool{Path: script}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := tool.Version(ctx); err == nil {
		t.Fatal("sleeping binary must error via context")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("version call not bounded")
	}
}
