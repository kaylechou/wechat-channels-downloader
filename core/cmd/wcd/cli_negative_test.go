package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CLI argument negatives beyond main_test.go: unknown flags, missing
// flag values, extra positionals and contradictory ca modes must all
// be errors, never silently accepted.
func TestParseCAArgsNegatives(t *testing.T) {
	for _, args := range [][]string{
		{"ensure", "--files-only"}, // ensure + files-only is contradictory
		{"ensure", "--bogus"},
		{"remove", "--ca-dir"}, // missing value
		{"remove", "extra-positional"},
		{"remove", "--ca-dir", "/tmp/x", "extra"},
		{"uninstall", "--files-only"},
		{"REMOVE"}, // case-sensitive subcommand
		{"--help"}, // not a ca subcommand
		{""},
	} {
		if _, _, _, err := parseCAArgs(args); err == nil {
			t.Errorf("parseCAArgs(%v) must error", args)
		}
	}
	// Single-dash forms and repeated --ca-dir (last wins) are accepted.
	action, dir, system, err := parseCAArgs([]string{"remove", "-ca-dir", "/tmp/a", "--ca-dir", "/tmp/b"})
	if err != nil || action != "remove" || dir != "/tmp/b" || !system {
		t.Fatalf("parseCAArgs repeated ca-dir = %q %q %v %v", action, dir, system, err)
	}
}

func TestValidateTokenNegatives(t *testing.T) {
	for _, bad := range []string{"", "   ", "\t\n", strings.Repeat("x", minTokenLen-1)} {
		if _, err := validateToken(bad, "test"); err == nil {
			t.Errorf("token %q must be refused", bad)
		}
	}
	// Surrounding whitespace (stdin newline) is trimmed before the
	// length check, so a padded short token still fails.
	if _, err := validateToken("  short\n", "stdin"); err == nil {
		t.Error("padded short token must be refused")
	}
	got, err := validateToken(strings.Repeat("y", minTokenLen)+"\n", "stdin")
	if err != nil || len(got) != minTokenLen {
		t.Fatalf("exact-length token: %q %v", got, err)
	}
}

// Token file in a nonexistent directory errors; cleanup of a missing
// file is a no-op (exit path must not fail on it).
func TestTokenFileNegatives(t *testing.T) {
	dir := t.TempDir()
	if err := writeTokenFile(filepath.Join(dir, "nope", "api-token"), strings.Repeat("t", 20)); err == nil {
		t.Error("token file under missing dir must error")
	}
	removeTokenFileIfOurs(filepath.Join(dir, "missing"), strings.Repeat("t", 20))
	// A directory at the token path is not replaced.
	sub := filepath.Join(dir, "api-token")
	os.Mkdir(sub, 0o755)
	if err := writeTokenFile(sub, strings.Repeat("t", 20)); err == nil {
		t.Error("directory at token path must be refused")
	}
	if fi, err := os.Stat(sub); err != nil || !fi.IsDir() {
		t.Error("token-path directory must be untouched")
	}
}
