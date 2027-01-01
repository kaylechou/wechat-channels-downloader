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
	"strings"
	"time"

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
func FoldHome(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" || p == "" {
		return p
	}
	if p == home {
		return "~"
	}
	if strings.HasPrefix(p, home+string(filepath.Separator)) {
		return "~" + p[len(home):]
	}
	return p
}

func (r *Report) redact() {
	r.Env.WeChatPath = FoldHome(r.Env.WeChatPath)
	r.Env.EngineConfig = FoldHome(r.Env.EngineConfig)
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
	return strings.ReplaceAll(s, home, "~")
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
