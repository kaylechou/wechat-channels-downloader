package download

// Task centre (0.1.5, borrowed from res-downloader's task centre):
// pause / resume / cancel / retry / delete plus persistent history.
//
// Pause and cancel both cancel the task context; the difference is the
// terminal status they land in (paused vs cancelled) and that a paused
// task keeps its .part/segment state for an exact resume. Retry and
// resume re-run the same task record (same id) from the retained
// capture item, so resume-after-restart works from history too.
//
// History persistence: task records + the capture item needed to retry
// (media URL + decodeKey) are written atomically to HistoryPath with
// 0600 permissions. That file therefore contains a playable URL and
// its key — it lives in the app data dir (~/.wcd), never in the
// download folders, and diagnostics must never include it.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wcd/internal/capture"
)

// Options are per-task download choices from the UI.
type Options struct {
	NameTemplate  string `json:"name_template,omitempty"`  // {title}{author}{date}{quality}
	AudioFormat   string `json:"audio_format,omitempty"`   // m4a|mp3|wav|flac
	WriteMetadata bool   `json:"write_metadata,omitempty"` // title/author/cover into outputs
	Connections   int    `json:"connections,omitempty"`    // 1=single, >1 segmented
	QualityLabel  string `json:"quality_label,omitempty"`
}

func (o Options) normalized() Options {
	switch strings.ToLower(strings.TrimSpace(o.AudioFormat)) {
	case "mp3", "wav", "flac":
		o.AudioFormat = strings.ToLower(strings.TrimSpace(o.AudioFormat))
	default:
		o.AudioFormat = "m4a"
	}
	if o.Connections < 1 {
		o.Connections = 1
	}
	if o.Connections > 16 {
		o.Connections = 16
	}
	if len(o.NameTemplate) > 200 {
		o.NameTemplate = o.NameTemplate[:200]
	}
	return o
}

type taskControl struct {
	item   capture.Item
	opts   Options
	cancel context.CancelFunc
	// stopKind is set before cancelling: "paused" or "cancelled".
	// Empty means an external/queue cancellation.
	stopKind string
	running  bool
}

func (m *Manager) controls() map[string]*taskControl {
	if m.ctl == nil {
		m.ctl = map[string]*taskControl{}
	}
	return m.ctl
}

func (m *Manager) findTaskLocked(id string) *Task {
	for _, t := range m.tasks {
		if t.ID == id {
			return t
		}
	}
	return nil
}

func isTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "cancelled"
}

// Pause stops a queued/downloading task, keeping resumable state.
func (m *Manager) Pause(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.findTaskLocked(id)
	if t == nil {
		return fmt.Errorf("任务不存在: %s", id)
	}
	switch t.Status {
	case "queued", "downloading":
	default:
		return fmt.Errorf("当前状态（%s）不能暂停，可取消或等其完成", t.Status)
	}
	ctl := m.controls()[id]
	if ctl == nil || ctl.cancel == nil {
		t.Status = "paused"
		m.saveHistoryLocked()
		return nil
	}
	ctl.stopKind = "paused"
	ctl.cancel()
	return nil
}

// Cancel stops a task for good (retry can still revive it). The .part
// is kept so a later retry resumes instead of restarting.
func (m *Manager) Cancel(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.findTaskLocked(id)
	if t == nil {
		return fmt.Errorf("任务不存在: %s", id)
	}
	if isTerminal(t.Status) {
		return fmt.Errorf("任务已结束（%s），无需取消", t.Status)
	}
	ctl := m.controls()[id]
	if ctl == nil || ctl.cancel == nil || t.Status == "paused" {
		t.Status = "cancelled"
		t.Error = ""
		m.saveHistoryLocked()
		return nil
	}
	ctl.stopKind = "cancelled"
	ctl.cancel()
	return nil
}

// Resume restarts a paused task from its retained .part/segment state.
func (m *Manager) Resume(id string) error { return m.restart(id, "paused") }

// Retry restarts a failed/cancelled task.
func (m *Manager) Retry(id string) error { return m.restart(id, "failed", "cancelled") }

func (m *Manager) restart(id string, from ...string) error {
	m.mu.Lock()
	t := m.findTaskLocked(id)
	if t == nil {
		m.mu.Unlock()
		return fmt.Errorf("任务不存在: %s", id)
	}
	ok := false
	for _, s := range from {
		if t.Status == s {
			ok = true
		}
	}
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("当前状态（%s）不能执行此操作", t.Status)
	}
	ctl := m.controls()[id]
	if ctl == nil {
		m.mu.Unlock()
		return fmt.Errorf("任务缺少捕获信息，无法继续（请重新捕获后下载）")
	}
	if ctl.running {
		m.mu.Unlock()
		return fmt.Errorf("任务正在运行")
	}
	// A retry of a task that already produced outputs must not claim
	// the same names again; run() claims fresh unique paths, and the
	// old outputs stay listed until the new run replaces the record.
	t.Status = "queued"
	t.Error = ""
	item, opts := ctl.item, ctl.opts
	m.saveHistoryLocked()
	m.mu.Unlock()
	go m.run(context.Background(), t, item, opts)
	return nil
}

// Delete removes a non-running task record (and its history entry).
// Downloaded files and .part state are left on disk.
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, t := range m.tasks {
		if t.ID != id {
			continue
		}
		if !isTerminal(t.Status) && t.Status != "paused" {
			return fmt.Errorf("任务进行中（%s），请先暂停或取消再删除记录", t.Status)
		}
		m.tasks = append(m.tasks[:i], m.tasks[i+1:]...)
		delete(m.controls(), id)
		m.saveHistoryLocked()
		return nil
	}
	return fmt.Errorf("任务不存在: %s", id)
}

// --- persistent history ---

type historyEntry struct {
	Task Task         `json:"task"`
	Item capture.Item `json:"item"`
	Opts Options      `json:"opts"`
}

// SetHistoryPath enables persistence and loads any prior history.
// Tasks that were mid-flight when the app closed come back as paused
// (interrupted), never as silently-running or done.
func (m *Manager) SetHistoryPath(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.HistoryPath = path
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(b) > 16<<20 {
		return fmt.Errorf("任务历史文件过大，拒绝加载")
	}
	var entries []historyEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return fmt.Errorf("任务历史损坏（已保留原文件）: %w", err)
	}
	for _, e := range entries {
		t := e.Task
		if !isTerminal(t.Status) && t.Status != "paused" {
			t.Status = "paused"
			t.Error = "上次关闭时中断，可继续下载"
		}
		task := t
		m.tasks = append(m.tasks, &task)
		m.controls()[task.ID] = &taskControl{item: e.Item, opts: e.Opts.normalized()}
		// Keep the id sequence ahead of restored ids (t<N>).
		var n int
		if _, err := fmt.Sscanf(task.ID, "t%d", &n); err == nil && n > m.seq {
			m.seq = n
		}
	}
	if len(m.tasks) > 200 {
		m.tasks = append([]*Task(nil), m.tasks[len(m.tasks)-200:]...)
	}
	return nil
}

// saveHistoryLocked persists history; caller holds m.mu. Best-effort:
// a history write failure must not fail the download itself.
func (m *Manager) saveHistoryLocked() {
	if m.HistoryPath == "" {
		return
	}
	entries := make([]historyEntry, 0, len(m.tasks))
	for _, t := range m.tasks {
		e := historyEntry{Task: *t}
		if ctl := m.controls()[t.ID]; ctl != nil {
			e.Item, e.Opts = ctl.item, ctl.opts
		}
		entries = append(entries, e)
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return
	}
	dir := filepath.Dir(m.HistoryPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(dir, ".wcd-history-*")
	if err != nil {
		return
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(tmp)
		return
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, m.HistoryPath); err != nil {
		os.Remove(tmp)
	}
}

// RenderName applies a filename template. Supported placeholders:
// {title} {author} {date} {quality}. Empty values collapse with their
// surrounding separators so "标题--20270101" never appears. The result
// is always passed through SafeName.
func RenderName(template string, item capture.Item, quality string, now time.Time) string {
	if strings.TrimSpace(template) == "" {
		template = "{title}-{author}-{date}"
	}
	repl := map[string]string{
		"{title}":   SafeName(item.Title),
		"{author}":  "",
		"{date}":    now.Format("20060102"),
		"{quality}": SafeName(quality),
	}
	if strings.TrimSpace(item.Author) != "" {
		repl["{author}"] = SafeName(item.Author)
	}
	if strings.TrimSpace(quality) == "" {
		repl["{quality}"] = ""
	}
	out := template
	for k, v := range repl {
		out = strings.ReplaceAll(out, k, v)
	}
	// Collapse separator runs left by empty placeholders.
	for _, sep := range []string{"--", "__", "  ", "-_", "_-", " -", "- "} {
		for strings.Contains(out, sep) {
			out = strings.ReplaceAll(out, sep, sep[:1])
		}
	}
	out = strings.Trim(out, " -_.")
	if out == "" {
		out = SafeName(item.Title)
	}
	return SafeName(out)
}
