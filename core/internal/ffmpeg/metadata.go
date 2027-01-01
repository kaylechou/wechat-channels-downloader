package ffmpeg

// Audio format extraction and metadata/cover writing.
//
// This file follows the package safety contract (see ffmpeg.go): every
// exec has a timeout and WaitDelay, arguments never go through a shell,
// output is produced in a temp file in the destination directory and
// only moved into place on success, and existing files are never
// silently overwritten (ExtractAudioFormat) or destroyed on failure
// (WriteMetadata replaces atomically and leaves the original intact
// when anything fails).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Audio formats accepted by ExtractAudioFormat.
const (
	FormatM4A  = "m4a"  // AAC stream copy (no re-encode) when possible
	FormatMP3  = "mp3"  // libmp3lame, 192k
	FormatWAV  = "wav"  // pcm_s16le
	FormatFLAC = "flac" // native FLAC encoder
)

// maxMetaRunes caps title/author after sanitisation. Longer values are
// truncated (on a rune boundary), not rejected: download titles can be
// arbitrarily long and a truncated tag beats a failed write.
const maxMetaRunes = 512

// maxCoverBytes caps the cover image WriteMetadata will embed.
const maxCoverBytes = 20 << 20

// normalizeAudioFormat canonicalises a format string: surrounding
// space and one leading dot are stripped, case is folded, and the
// empty string means the default (m4a). Anything else that is not a
// known format is an error.
func normalizeAudioFormat(format string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	f = strings.TrimPrefix(f, ".")
	if f == "" {
		return FormatM4A, nil
	}
	switch f {
	case FormatM4A, FormatMP3, FormatWAV, FormatFLAC:
		return f, nil
	}
	return "", fmt.Errorf("不支持的音频格式 %q（可选 m4a/mp3/wav/flac）", format)
}

// audioCodecArgs returns the encoder arguments and muxer for a
// normalised format. m4a is stream copy: the source audio in a
// Channels download is AAC, so copying is lossless and instant.
// ExtractAudioFormat falls back to re-encoding AAC if the copy fails
// (e.g. the source audio is not AAC and cannot live in an m4a).
func audioCodecArgs(format string) (codecArgs []string, muxer string) {
	switch format {
	case FormatMP3:
		return []string{"-c:a", "libmp3lame", "-b:a", "192k"}, "mp3"
	case FormatWAV:
		return []string{"-c:a", "pcm_s16le"}, "wav"
	case FormatFLAC:
		return []string{"-c:a", "flac"}, "flac"
	default: // m4a
		return []string{"-c:a", "copy"}, "ipod"
	}
}

// ExtractAudioFormat extracts the audio track of in into out in the
// requested format ("m4a" default when format is empty, "mp3", "wav"
// or "flac"; case-insensitive, a leading dot is tolerated).
//
// The extension of out must match format (case-insensitive); a
// mismatch — or a missing extension — is an error rather than a
// silently mislabelled file, so callers name the output after the
// format they asked for. Like ExtractAudio it refuses in == out and
// refuses to overwrite an existing out; the result is built in a temp
// file in the same directory and linked into place only on success.
//
// m4a copies the AAC stream without re-encoding; if the copy fails
// because the source audio is not AAC, it retries once re-encoding to
// AAC 192k (the same encode ExtractAudio performs) instead of
// failing the extraction.
func (t *Tool) ExtractAudioFormat(ctx context.Context, in, out, format string) error {
	format, err := normalizeAudioFormat(format)
	if err != nil {
		return err
	}
	if in == "" || out == "" {
		return fmt.Errorf("输入/输出路径为空")
	}
	if ext := strings.ToLower(filepath.Ext(out)); ext != "."+format {
		return fmt.Errorf("输出扩展名 %q 与格式 %q 不符，拒绝生成名实不符的文件: %s", ext, format, out)
	}
	if sameFile(in, out) {
		return fmt.Errorf("拒绝原地提取：输入与输出是同一文件")
	}
	if fi, err := os.Stat(in); err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("输入不是普通文件: %s", in)
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("输出已存在，拒绝覆盖: %s", out)
	}

	codecArgs, muxer := audioCodecArgs(format)
	attempts := [][]string{codecArgs}
	if format == FormatM4A {
		// Copy first; AAC re-encode only as a fallback (see doc).
		attempts = append(attempts, []string{"-c:a", "aac", "-b:a", "192k"})
	}

	timeout := 30 * time.Minute
	if t != nil && t.Timeout > 0 {
		timeout = t.Timeout
	}
	ctx, cancel := withCap(ctx, timeout)
	defer cancel()

	var lastErr error
	for _, ca := range attempts {
		tmp, err := t.runToTemp(ctx, filepath.Dir(out), ".wcd-audio-*."+format,
			append([]string{"-nostdin", "-n", "-i", in, "-vn"}, append(ca, "-f", muxer)...))
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break // timeout/cancel: a retry would fail the same way
			}
			continue
		}
		defer os.Remove(tmp)
		if err := linkIntoPlace(tmp, out); err != nil {
			return err
		}
		return nil
	}
	return fmt.Errorf("ffmpeg 提取音频（%s）失败: %w", format, lastErr)
}

// runToTemp runs ffmpeg with args plus a fresh temp output path in dir
// (pattern as in os.CreateTemp) appended as the final argument, and
// returns the temp path on success. The caller owns the temp file and
// must remove or move it. On failure the temp file is removed.
func (t *Tool) runToTemp(ctx context.Context, dir, pattern string, args []string) (string, error) {
	tmpFile, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	tmp := tmpFile.Name()
	tmpFile.Close()
	os.Remove(tmp) // ffmpeg creates it; keep the unique name

	cmd := exec.CommandContext(ctx, t.bin(), append(args, tmp)...)
	cmd.WaitDelay = 5 * time.Second
	if b, err := cmd.CombinedOutput(); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("%v: %s", err, tail(string(b), 400))
	}
	if fi, err := os.Stat(tmp); err != nil || fi.Size() == 0 {
		os.Remove(tmp)
		return "", fmt.Errorf("ffmpeg 未产生输出")
	}
	return tmp, nil
}

// linkIntoPlace moves tmp to out without ever overwriting an existing
// out: hard-link first (fails if out appeared meanwhile), rename only
// when linking is impossible and out is still absent. Mirrors the
// landing logic in ExtractAudio.
func linkIntoPlace(tmp, out string) error {
	if err := os.Link(tmp, out); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("输出已存在，拒绝覆盖: %s", out)
		}
		if _, serr := os.Lstat(out); serr == nil {
			return fmt.Errorf("输出已存在，拒绝覆盖: %s", out)
		}
		return os.Rename(tmp, out)
	}
	return nil
}

// MetadataOutcome reports how WriteMetadata landed, so callers can
// tell a full write from a degraded one without parsing errors.
type MetadataOutcome int

const (
	// MetadataFull: everything requested was written (including the
	// cover, when one was given). Also returned for the no-op case
	// where title, author and cover were all empty.
	MetadataFull MetadataOutcome = iota
	// MetadataCoverDegraded: embedding the cover failed, so the file
	// was rewritten with title/artist only. The returned error is nil;
	// the media itself is intact and tagged, just coverless.
	MetadataCoverDegraded
)

func (o MetadataOutcome) String() string {
	if o == MetadataCoverDegraded {
		return "cover-degraded"
	}
	return "full"
}

// sanitizeMetaValue makes a title/author safe to store as a tag:
// control characters (including newlines) and other non-printable
// runes become single spaces, runs of whitespace collapse, the result
// is trimmed and truncated to maxMetaRunes runes. The value is passed
// to ffmpeg as one argv element ("title=<value>"), never through a
// shell, so no quoting/escaping is needed beyond this.
func sanitizeMetaValue(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.IsSpace(r) {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	out := b.String()
	if utf8.RuneCountInString(out) > maxMetaRunes {
		out = string([]rune(out)[:maxMetaRunes])
	}
	return strings.TrimSpace(out)
}

// probeStream is the slice of ffprobe stream info WriteMetadata needs
// to rebuild an mp4 without its previous cover.
type probeStream struct {
	Index       int    `json:"index"`
	CodecType   string `json:"codec_type"`
	Disposition struct {
		AttachedPic int `json:"attached_pic"`
	} `json:"disposition"`
}

// probeStreams lists the streams of path via the ffprobe sibling of
// the ffmpeg binary (same derivation as ProbeDuration).
func (t *Tool) probeStreams(ctx context.Context, path string) ([]probeStream, error) {
	bin := t.bin()
	dir, base := filepath.Split(bin)
	probeBase := strings.Replace(base, "ffmpeg", "ffprobe", 1)
	probe := filepath.Join(dir, probeBase)
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(probe), ".exe") {
		probe += ".exe"
	}
	ctx, cancel := withCap(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, probe, "-v", "error",
		"-show_entries", "stream=index,codec_type:stream_disposition=attached_pic",
		"-of", "json", path)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var v struct {
		Streams []probeStream `json:"streams"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return nil, err
	}
	return v.Streams, nil
}

// buildMetadataArgs assembles the ffmpeg arguments (minus the output
// path, which runToTemp appends) for one metadata rewrite attempt.
// ext is the lower-case extension of the media file including the dot;
// title/author are already sanitised (empty = leave that tag
// unchanged); streams is only consulted for mp4 with a cover, where
// the previous attached_pic must be dropped while the real video
// stream is kept — the caller guarantees streams is non-nil then.
//
// Everything is stream-copied (-c copy): writing tags/cover never
// re-encodes audio or video.
func buildMetadataArgs(path, ext, title, author, coverPath string, streams []probeStream, withCover bool) []string {
	args := []string{"-nostdin", "-n", "-i", path}
	if withCover {
		args = append(args, "-i", coverPath)
	}
	coverVideoIndex := 0 // index of the cover among output video streams
	switch {
	case withCover && ext == ".mp4":
		// Keep every stream except a previous cover; data/attachment
		// streams are dropped (they do not survive an mp4 remux
		// reliably and are not part of a Channels download).
		video := 0
		for _, s := range streams {
			if s.Disposition.AttachedPic != 0 {
				continue
			}
			switch s.CodecType {
			case "video", "audio", "subtitle":
				args = append(args, "-map", fmt.Sprintf("0:%d", s.Index))
				if s.CodecType == "video" {
					video++
				}
			}
		}
		coverVideoIndex = video
		args = append(args, "-map", "1:v:0")
	case withCover:
		// m4a/mp3/flac are audio containers: first audio stream plus
		// the cover. Any previous cover is dropped by not mapping it.
		args = append(args, "-map", "0:a:0", "-map", "1:v:0")
	default:
		args = append(args, "-map", "0")
	}
	args = append(args, "-c", "copy")
	if withCover {
		args = append(args, "-disposition:v:"+strconv.Itoa(coverVideoIndex), "attached_pic")
	}
	if title != "" {
		args = append(args, "-metadata", "title="+title)
	}
	if author != "" {
		args = append(args, "-metadata", "artist="+author)
	}
	switch ext {
	case ".mp3":
		// ID3v2.3 APIC is what players reliably read; ffmpeg's
		// default v2.4 cover is ignored by some of them.
		args = append(args, "-id3v2_version", "3")
	case ".mp4", ".m4a":
		// Keep moov at the front so the rewritten file stays
		// streamable like the original download.
		args = append(args, "-movflags", "+faststart")
	}
	return args
}

// WriteMetadata writes title, artist (author) and an optional cover
// image into the media file at path, in place. Supported containers:
// .mp4, .m4a, .mp3, .flac (by extension). Streams are copied, never
// re-encoded; the cover becomes an attached_pic stream (mp4/m4a covr,
// mp3 ID3v2.3 APIC, flac picture block).
//
// Semantics:
//   - title/author are sanitised (control characters stripped,
//     whitespace collapsed, truncated to 512 runes). An empty value
//     after sanitisation leaves that tag unchanged; it does not clear
//     an existing tag.
//   - coverPath may be empty (no cover). When given it must be an
//     existing regular .jpg/.jpeg/.png file of at most 20MB and must
//     differ from path; violations are errors before anything runs.
//   - If embedding the cover fails (undecodable image, container
//     refusing the picture, ffprobe unavailable for an mp4, ...), the
//     write is retried with title/artist only and the outcome is
//     MetadataCoverDegraded with a nil error. Only if that also fails
//     — or the context times out / is cancelled — is an error
//     returned.
//   - The rewrite is atomic from the caller's point of view: ffmpeg
//     writes a temp file in the same directory, and only on success
//     is it swapped over path (original permissions preserved). On
//     any failure the original file is byte-for-byte intact.
//   - path must be a regular file, not a symlink (the swap would
//     replace the link, not its target).
//   - title, author and cover all empty is a no-op success
//     (MetadataFull) and does not touch the file.
func (t *Tool) WriteMetadata(ctx context.Context, path, title, author, coverPath string) (MetadataOutcome, error) {
	if path == "" {
		return MetadataFull, fmt.Errorf("媒体路径为空")
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".mp4", ".m4a", ".mp3", ".flac":
	default:
		return MetadataFull, fmt.Errorf("不支持写入元数据的容器 %q（可选 mp4/m4a/mp3/flac）: %s", ext, path)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return MetadataFull, err
	}
	if !fi.Mode().IsRegular() {
		return MetadataFull, fmt.Errorf("媒体不是普通文件（符号链接等拒绝原地改写）: %s", path)
	}
	title = sanitizeMetaValue(title)
	author = sanitizeMetaValue(author)
	if coverPath != "" {
		if sameFile(path, coverPath) {
			return MetadataFull, fmt.Errorf("拒绝把媒体文件本身当封面: %s", coverPath)
		}
		switch strings.ToLower(filepath.Ext(coverPath)) {
		case ".jpg", ".jpeg", ".png":
		default:
			return MetadataFull, fmt.Errorf("封面只支持 jpg/png: %s", coverPath)
		}
		cfi, err := os.Stat(coverPath)
		if err != nil {
			return MetadataFull, err
		}
		if !cfi.Mode().IsRegular() {
			return MetadataFull, fmt.Errorf("封面不是普通文件: %s", coverPath)
		}
		if cfi.Size() == 0 || cfi.Size() > maxCoverBytes {
			return MetadataFull, fmt.Errorf("封面大小不合法（%d 字节，上限 %d）: %s", cfi.Size(), maxCoverBytes, coverPath)
		}
	}
	if title == "" && author == "" && coverPath == "" {
		return MetadataFull, nil // nothing requested; leave file untouched
	}

	timeout := 30 * time.Minute
	if t != nil && t.Timeout > 0 {
		timeout = t.Timeout
	}
	ctx, cancel := withCap(ctx, timeout)
	defer cancel()

	dir := filepath.Dir(path)
	pattern := ".wcd-meta-*" + ext

	attempt := func(withCover bool) error {
		var streams []probeStream
		if withCover && ext == ".mp4" {
			// Need the stream layout to drop a previous cover
			// without dropping the real video. A probe failure is
			// treated as a cover failure (caller degrades).
			streams, err = t.probeStreams(ctx, path)
			if err != nil {
				return fmt.Errorf("ffprobe 读取流布局失败: %w", err)
			}
			if len(streams) == 0 {
				return fmt.Errorf("ffprobe 未读到任何流: %s", path)
			}
		}
		args := buildMetadataArgs(path, ext, title, author, coverPath, streams, withCover)
		tmp, err := t.runToTemp(ctx, dir, pattern, args)
		if err != nil {
			return err
		}
		defer os.Remove(tmp)
		if err := os.Chmod(tmp, fi.Mode().Perm()); err != nil {
			return err
		}
		return swapIntoPlace(tmp, path)
	}

	if coverPath != "" {
		if err := attempt(true); err == nil {
			return MetadataFull, nil
		} else if ctx.Err() != nil {
			return MetadataFull, fmt.Errorf("写入元数据失败: %w", err)
		}
		// Cover embedding failed: degrade to tags only. The original
		// is still intact; the retry rewrites it without the cover.
		if err := attempt(false); err != nil {
			return MetadataCoverDegraded, fmt.Errorf("写入元数据失败（封面嵌入亦失败）: %w", err)
		}
		return MetadataCoverDegraded, nil
	}
	if err := attempt(false); err != nil {
		return MetadataFull, fmt.Errorf("写入元数据失败: %w", err)
	}
	return MetadataFull, nil
}

// swapIntoPlace atomically replaces path with tmp. os.Rename cannot
// replace an existing file on Windows, so the original is first moved
// to a unique backup name (same pattern as ApplyUpdate), tmp is moved
// in, and the backup is removed; if moving tmp in fails the backup is
// restored. tmp and path must be in the same directory.
func swapIntoPlace(tmp, path string) error {
	bakFile, err := os.CreateTemp(filepath.Dir(path), ".wcd-meta-bak-*")
	if err != nil {
		return err
	}
	bak := bakFile.Name()
	bakFile.Close()
	os.Remove(bak) // keep the unique name only
	if err := os.Rename(path, bak); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		if rbErr := os.Rename(bak, path); rbErr != nil {
			return fmt.Errorf("替换失败且回滚失败（原文件在 %s）: %v / %v", bak, err, rbErr)
		}
		return err
	}
	os.Remove(bak)
	return nil
}
