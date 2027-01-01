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

// FindEngineConfig searches known WeChat data locations.
func FindEngineConfig() string {
	home, _ := os.UserHomeDir()
	candidates := []string{}
	if appdata := os.Getenv("APPDATA"); appdata != "" {
		candidates = append(candidates,
			filepath.Join(appdata, "Tencent", "WeChat", "engineConfig.json"),
			filepath.Join(appdata, "Tencent", "xwechat", "engineConfig.json"),
		)
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, "Documents", "WeChat Files", "engineConfig.json"),
			filepath.Join(home, "Library", "Containers", "com.tencent.xinWeChat", "Data", "engineConfig.json"),
		)
	}
	for _, c := range candidates {
		if fi, err := os.Lstat(c); err == nil && fi.Mode().IsRegular() {
			return c
		}
	}
	return ""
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
