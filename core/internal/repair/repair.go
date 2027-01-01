// Package repair backs up and minimally patches WeChat's engineConfig.json
// (featureSwitch.handleFinder) to fall back to the web rendering path when
// the LiteApp path cannot be captured.
//
// Safety contract: a null / non-object config, a non-object featureSwitch
// or a non-bool handleFinder is refused (never panics, never clobbers);
// numbers are decoded with UseNumber so big integers keep full precision;
// the backup is created O_EXCL with a unique name (never overwritten) and
// its SHA-256 is recorded; Restore verifies the backup (hash when known,
// backup naming, valid JSON object) before atomically replacing the
// config, preserving the config's file mode. Symlinked configs/backups
// are refused so a rename cannot silently replace a link target path.
package repair

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Record struct {
	ConfigPath   string    `json:"config_path"`
	BackupPath   string    `json:"backup_path"`
	BackupSHA256 string    `json:"backup_sha256,omitempty"`
	OldValue     *bool     `json:"old_handle_finder,omitempty"`
	NewValue     bool      `json:"new_handle_finder"`
	PatchedAt    time.Time `json:"patched_at"`
}

// Search bounds for FindEngineConfig: engineConfig.json lives at most
// a few levels below a WeChat data root (e.g.
// Documents\xwechat_files\all_users\config\engineConfig.json), and
// account trees can be huge, so the walk is depth- and count-capped.
const (
	maxEngineConfigDepth     = 3
	maxEngineConfigDirsPerRt = 2048
	maxEngineConfigDirsTotal = 8192
	engineConfigFileName     = "engineConfig.json"
)

// engineConfigRoots lists WeChat data roots across client generations:
// WeChat 3.x (Tencent\WeChat, Documents\WeChat Files), Weixin 4.x
// (Tencent\Weixin / Tencent\xwechat under Roaming or Local,
// Documents\xwechat_files / Weixin Files, incl. OneDrive-redirected
// Documents), and the macOS container.
func engineConfigRoots() []string {
	var roots []string
	seen := map[string]bool{}
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			roots = append(roots, p)
		}
	}
	for _, env := range []string{"APPDATA", "LOCALAPPDATA"} {
		if base := os.Getenv(env); base != "" {
			for _, name := range []string{"WeChat", "Weixin", "xwechat"} {
				add(filepath.Join(base, "Tencent", name))
			}
		}
	}
	docNames := []string{"WeChat Files", "xwechat_files", "Weixin Files"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, name := range docNames {
			add(filepath.Join(home, "Documents", name))
		}
		add(filepath.Join(home, "Library", "Containers",
			"com.tencent.xinWeChat", "Data"))
	}
	if od := os.Getenv("OneDrive"); od != "" {
		for _, name := range docNames {
			add(filepath.Join(od, "Documents", name))
		}
	}
	return roots
}

// skipEngineConfigDir prunes cache/blob trees that never hold
// engineConfig.json but would burn the directory budget.
func skipEngineConfigDir(name string) bool {
	switch strings.ToLower(name) {
	case "cache", "code cache", "gpucache", "crashpad",
		"blob_storage", "service worker", "filestorage":
		return true
	}
	return false
}

// FindEngineConfig searches known WeChat data locations. When several
// engineConfig.json files exist (old 3.x tree plus new 4.x tree, or
// several accounts), the most recently modified one wins — that is
// the tree the running client actually uses; ties break toward the
// shallower path, then the earlier root. Symlinked files/dirs are
// never followed (Patch refuses symlinked configs anyway).
func FindEngineConfig() string {
	return findEngineConfigIn(engineConfigRoots())
}

func findEngineConfigIn(roots []string) string {
	type candidate struct {
		path    string
		mod     time.Time
		depth   int
		rootIdx int
	}
	type queueItem struct {
		dir     string
		depth   int
		rootIdx int
	}
	var best *candidate
	seenFile := map[string]bool{}
	totalDirs := 0
	for rootIdx, root := range roots {
		// Breadth-first per root so shallow, likely locations
		// (root, all_users\config) are reached before deep
		// account trees consume the budget.
		queue := []queueItem{{dir: root, depth: 0, rootIdx: rootIdx}}
		dirsThisRoot := 0
		for len(queue) > 0 {
			if dirsThisRoot >= maxEngineConfigDirsPerRt ||
				totalDirs >= maxEngineConfigDirsTotal {
				break
			}
			item := queue[0]
			queue = queue[1:]
			dirsThisRoot++
			totalDirs++
			entries, err := os.ReadDir(item.dir)
			if err != nil {
				continue
			}
			sort.Slice(entries, func(i, j int) bool {
				return entries[i].Name() < entries[j].Name()
			})
			for _, e := range entries {
				if e.Type()&os.ModeSymlink != 0 {
					continue
				}
				full := filepath.Join(item.dir, e.Name())
				if e.IsDir() {
					if item.depth < maxEngineConfigDepth &&
						!skipEngineConfigDir(e.Name()) {
						queue = append(queue, queueItem{
							dir: full, depth: item.depth + 1,
							rootIdx: item.rootIdx,
						})
					}
					continue
				}
				if !strings.EqualFold(e.Name(), engineConfigFileName) ||
					seenFile[full] {
					continue
				}
				fi, err := os.Lstat(full)
				if err != nil || !fi.Mode().IsRegular() {
					continue
				}
				seenFile[full] = true
				cand := candidate{
					path: full, mod: fi.ModTime(),
					depth: item.depth, rootIdx: item.rootIdx,
				}
				if best == nil || cand.mod.After(best.mod) ||
					(cand.mod.Equal(best.mod) &&
						(cand.depth < best.depth ||
							(cand.depth == best.depth &&
								cand.rootIdx < best.rootIdx))) {
					c := cand
					best = &c
				}
			}
		}
	}
	if best == nil {
		return ""
	}
	return best.path
}

func parseConfig(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("engineConfig.json 不是合法 JSON，拒绝修改: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("engineConfig.json 含多余内容，拒绝修改")
	}
	obj, ok := doc.(map[string]any)
	if !ok || obj == nil {
		return nil, fmt.Errorf("engineConfig.json 不是 JSON 对象（null/数组/标量），拒绝修改")
	}
	return obj, nil
}

func featureSwitch(doc map[string]any, create bool) (map[string]any, error) {
	v, present := doc["featureSwitch"]
	if !present {
		if !create {
			return nil, nil
		}
		fs := map[string]any{}
		doc["featureSwitch"] = fs
		return fs, nil
	}
	fs, ok := v.(map[string]any)
	if !ok || fs == nil {
		return nil, fmt.Errorf("featureSwitch 不是 JSON 对象，拒绝修改")
	}
	return fs, nil
}

func readRegularNoSymlink(path string) ([]byte, os.FileMode, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, 0, fmt.Errorf("拒绝操作符号链接: %s", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("不是普通文件: %s", path)
	}
	raw, err := os.ReadFile(path)
	return raw, fi.Mode().Perm(), err
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".wcd-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error { f.Close(); os.Remove(tmp); return err }
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// createBackup writes raw to a fresh unique backup next to the config.
// O_EXCL guarantees an existing (original) backup is never overwritten,
// even for two patches inside the same second.
func createBackup(configPath string, raw []byte) (string, error) {
	for i := 0; i < 100; i++ {
		suffix := time.Now().Format("20060102-150405.000000000")
		if i > 0 {
			b := make([]byte, 4)
			rand.Read(b)
			suffix += "-" + hex.EncodeToString(b)
		}
		backup := fmt.Sprintf("%s.wcd-backup-%s", configPath, suffix)
		f, err := os.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		if _, err := f.Write(raw); err != nil {
			f.Close()
			os.Remove(backup)
			return "", err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			os.Remove(backup)
			return "", err
		}
		if err := f.Close(); err != nil {
			os.Remove(backup)
			return "", err
		}
		return backup, nil
	}
	return "", fmt.Errorf("无法创建不重名的备份文件")
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Patch sets featureSwitch.handleFinder=false after backing up the file.
func Patch(configPath string) (*Record, error) {
	if configPath == "" {
		return nil, fmt.Errorf("配置路径为空")
	}
	raw, mode, err := readRegularNoSymlink(configPath)
	if err != nil {
		return nil, err
	}
	doc, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	fs, err := featureSwitch(doc, true)
	if err != nil {
		return nil, err
	}
	var old *bool
	if v, present := fs["handleFinder"]; present {
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("handleFinder 不是布尔值，拒绝修改")
		}
		old = &b
	}
	backup, err := createBackup(configPath, raw)
	if err != nil {
		return nil, fmt.Errorf("备份失败，拒绝修改: %w", err)
	}
	fs["handleFinder"] = false
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := writeAtomic(configPath, buf.Bytes(), mode); err != nil {
		return nil, fmt.Errorf("写入配置失败（备份在 %s）: %w", backup, err)
	}
	// Verify what landed; roll back from the backup on mismatch.
	if v, verr := CurrentValue(configPath); verr != nil || v == nil || *v {
		rbErr := writeAtomic(configPath, raw, mode)
		return nil, fmt.Errorf("修改后校验失败，已尝试回滚（回滚错误: %v），备份在 %s", rbErr, backup)
	}
	return &Record{
		ConfigPath: configPath, BackupPath: backup, BackupSHA256: sha256Hex(raw),
		OldValue: old, NewValue: false, PatchedAt: time.Now(),
	}, nil
}

// Restore copies the verified backup back over the config (byte-for-byte).
func Restore(rec *Record) error {
	if rec == nil || rec.ConfigPath == "" || rec.BackupPath == "" {
		return fmt.Errorf("还原记录不完整")
	}
	// Without a recorded hash (e.g. CLI -backup), the backup must at least
	// carry our backup naming next to the config; an arbitrary file must
	// not be silently installed as engineConfig.json.
	if rec.BackupSHA256 == "" {
		base := filepath.Base(rec.BackupPath)
		cfgBase := filepath.Base(rec.ConfigPath)
		if !strings.HasPrefix(base, cfgBase+".wcd-backup-") {
			return fmt.Errorf("备份文件名不符合 wcd 备份命名，拒绝还原: %s", rec.BackupPath)
		}
	}
	raw, _, err := readRegularNoSymlink(rec.BackupPath)
	if err != nil {
		return fmt.Errorf("备份不可用，拒绝还原: %w", err)
	}
	if rec.BackupSHA256 != "" && !strings.EqualFold(sha256Hex(raw), rec.BackupSHA256) {
		return fmt.Errorf("备份 SHA-256 与记录不一致，拒绝还原")
	}
	if _, err := parseConfig(raw); err != nil {
		return fmt.Errorf("备份内容不是合法配置对象，拒绝还原: %w", err)
	}
	// Preserve the current config's mode; refuse a symlinked config.
	_, mode, err := readRegularNoSymlink(rec.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			mode = 0o600
		} else {
			return err
		}
	}
	return writeAtomic(rec.ConfigPath, raw, mode)
}

// CurrentValue reports the current handleFinder value (nil = unset).
func CurrentValue(configPath string) (*bool, error) {
	raw, _, err := readRegularNoSymlink(configPath)
	if err != nil {
		return nil, err
	}
	doc, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	fs, err := featureSwitch(doc, false)
	if err != nil || fs == nil {
		return nil, err
	}
	v, present := fs["handleFinder"]
	if !present {
		return nil, nil
	}
	b, ok := v.(bool)
	if !ok {
		return nil, fmt.Errorf("handleFinder 不是布尔值")
	}
	return &b, nil
}
