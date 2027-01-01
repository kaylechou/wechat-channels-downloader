// Package diag builds a redacted diagnostic report: versions, render path,
// proxy/cert state, capture hosts and task outcomes. Never includes account,
// cookies, chat content, decode keys, or full media URLs; home-directory
// prefixes in paths are folded to "~".
package diag

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"wcd/internal/detect"
)

// CaptureSummary is one captured item, redacted: no media/cover URL, no key.
type CaptureSummary struct {
	Title      string    `json:"title"`
	Author     string    `json:"author,omitempty"`
	SourceHost string    `json:"source_host,omitempty"`
	HasKey     bool      `json:"has_key"`
	Specs      int       `json:"spec_count"`
	CapturedAt time.Time `json:"captured_at"`
}

// TaskSummary is one download task outcome. OutFiles are home-folded.
type TaskSummary struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Mode     string   `json:"mode"`
	Status   string   `json:"status"`
	Progress float64  `json:"progress"`
	Error    string   `json:"error,omitempty"`
	OutFiles []string `json:"out_files,omitempty"`
	SaveDir  string   `json:"save_dir,omitempty"`
	Quality  string   `json:"quality,omitempty"`
}

type Report struct {
	GeneratedAt time.Time        `json:"generated_at"`
	AppVersion  string           `json:"app_version"`
	Env         detect.Report    `json:"env"`
	RulesVer    int              `json:"rules_version"`
	Captures    []CaptureSummary `json:"captures,omitempty"`
	Tasks       []TaskSummary    `json:"tasks,omitempty"`
	Notes       []string         `json:"notes,omitempty"`
}

// FoldHome replaces the user's home directory prefix with "~" for sharing.
// Windows paths are matched case-insensitively and with either separator
// (C:\Users\Chou vs c:/users/chou/...), since Windows itself treats them
// as the same directory; leaking the account name through a differently
// cased path would defeat the redaction. POSIX paths stay case-sensitive.
func FoldHome(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" || p == "" {
		return p
	}
	return foldHome(p, home, windowsStyle(home) || windowsStyle(p))
}

func windowsStyle(p string) bool {
	if runtime.GOOS == "windows" {
		return true
	}
	if strings.Contains(p, `\`) {
		return true
	}
	// Drive-letter path such as C:/Users/... even with forward slashes.
	return len(p) >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\') &&
		((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'))
}

func isSep(r rune) bool { return r == '/' || r == '\\' }

// matchHomePrefix reports how many bytes of p the home prefix consumes,
// or -1. Matching is rune-wise so case folding never splits a UTF-8
// sequence; separators match either slash when ci (Windows style).
func matchHomePrefix(p, home string, ci bool) int {
	home = strings.TrimRight(home, `/\`)
	if home == "" {
		return -1
	}
	pi, hi := 0, 0
	for hi < len(home) {
		if pi >= len(p) {
			return -1
		}
		pr, psz := utf8.DecodeRuneInString(p[pi:])
		hr, hsz := utf8.DecodeRuneInString(home[hi:])
		switch {
		case ci && isSep(pr) && isSep(hr):
		case ci && unicode.ToLower(pr) == unicode.ToLower(hr):
		case pr == hr:
		default:
			return -1
		}
		pi += psz
		hi += hsz
	}
	return pi
}

func foldHome(p, home string, ci bool) string {
	n := matchHomePrefix(p, home, ci)
	if n < 0 {
		return p
	}
	if n == len(p) {
		return "~"
	}
	// Boundary: the next character must be a separator, so a sibling
	// directory sharing the home name as a prefix is not folded.
	if r, _ := utf8.DecodeRuneInString(p[n:]); isSep(r) {
		return "~" + p[n:]
	}
	return p
}

func (r *Report) redact() {
	r.Env.WeChatPath = FoldHome(r.Env.WeChatPath)
	r.Env.EngineConfig = FoldHome(r.Env.EngineConfig)
	for i := range r.Notes {
		r.Notes[i] = foldHomeInText(r.Notes[i])
	}
	for i := range r.Tasks {
		r.Tasks[i].SaveDir = FoldHome(r.Tasks[i].SaveDir)
		for j := range r.Tasks[i].OutFiles {
			r.Tasks[i].OutFiles[j] = FoldHome(r.Tasks[i].OutFiles[j])
		}
		if r.Tasks[i].Error != "" {
			r.Tasks[i].Error = foldHomeInText(r.Tasks[i].Error)
		}
	}
}

func foldHomeInText(s string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return s
	}
	return foldHomeInTextWith(s, home, windowsStyle(home) || windowsStyle(s))
}

// foldHomeInTextWith folds every home-path occurrence inside free text
// (error strings, notes), case/separator-insensitively for Windows paths.
func foldHomeInTextWith(s, home string, ci bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if n := matchHomePrefix(s[i:], home, ci); n > 0 {
			rest := s[i+n:]
			// Accept end-of-text, a separator (path continues), or a
			// delimiter ending the path mention; reject a longer
			// sibling name such as C:\Users\Chou2.
			if rest == "" {
				b.WriteString("~")
				break
			}
			if r, _ := utf8.DecodeRuneInString(rest); isSep(r) || unicode.IsSpace(r) ||
				strings.ContainsRune(`"':;,)]}>`, r) {
				b.WriteString("~")
				i += n
				continue
			}
		}
		_, sz := utf8.DecodeRuneInString(s[i:])
		b.WriteString(s[i : i+sz])
		i += sz
	}
	return b.String()
}

// Export writes the report as a real JSON file under dir and returns its
// path. The filename carries nanoseconds plus randomness and is created
// with O_EXCL, so same-second exports never overwrite each other.
func Export(dir string, rep Report) (string, error) {
	if dir == "" {
		return "", fmt.Errorf("诊断目录未设置")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	rep.GeneratedAt = time.Now()
	rep.redact()
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	b = append(b, '\n')
	for attempt := 0; attempt < 20; attempt++ {
		var rnd [4]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", err
		}
		name := fmt.Sprintf("wcd-diag-%s-%s.json",
			rep.GeneratedAt.Format("20060102-150405.000000000"), hex.EncodeToString(rnd[:]))
		p := filepath.Join(dir, name)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		if _, err := f.Write(b); err != nil {
			f.Close()
			os.Remove(p)
			return "", err
		}
		if err := f.Close(); err != nil {
			os.Remove(p)
			return "", err
		}
		return p, nil
	}
	return "", fmt.Errorf("诊断文件名冲突重试耗尽")
}
