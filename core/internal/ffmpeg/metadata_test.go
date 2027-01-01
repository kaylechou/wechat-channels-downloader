package ffmpeg

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- pure unit tests (no ffmpeg needed) ----

func TestNormalizeAudioFormat(t *testing.T) {
	ok := map[string]string{
		"": FormatM4A, "m4a": FormatM4A, ".MP3": FormatMP3,
		" wav ": FormatWAV, "FLAC": FormatFLAC,
	}
	for in, want := range ok {
		got, err := normalizeAudioFormat(in)
		if err != nil || got != want {
			t.Errorf("normalizeAudioFormat(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"ogg", "aac", "mp4", "..mp3", "m4a;rm"} {
		if _, err := normalizeAudioFormat(in); err == nil {
			t.Errorf("normalizeAudioFormat(%q) must error", in)
		}
	}
}

func TestAudioCodecArgs(t *testing.T) {
	cases := map[string]struct {
		codec []string
		muxer string
	}{
		FormatM4A:  {[]string{"-c:a", "copy"}, "ipod"},
		FormatMP3:  {[]string{"-c:a", "libmp3lame", "-b:a", "192k"}, "mp3"},
		FormatWAV:  {[]string{"-c:a", "pcm_s16le"}, "wav"},
		FormatFLAC: {[]string{"-c:a", "flac"}, "flac"},
	}
	for format, want := range cases {
		codec, muxer := audioCodecArgs(format)
		if strings.Join(codec, " ") != strings.Join(want.codec, " ") || muxer != want.muxer {
			t.Errorf("audioCodecArgs(%q) = %v, %q; want %v, %q", format, codec, muxer, want.codec, want.muxer)
		}
	}
}

func TestSanitizeMetaValue(t *testing.T) {
	if got := sanitizeMetaValue("  标题\n第二行\t作者\x00\x07  "); got != "标题 第二行 作者" {
		t.Errorf("control chars: %q", got)
	}
	if got := sanitizeMetaValue("a\u2028b\u200bc"); got != "a b c" {
		t.Errorf("unicode separators: %q", got)
	}
	if got := sanitizeMetaValue(" \n\t "); got != "" {
		t.Errorf("all-whitespace must sanitise to empty: %q", got)
	}
	long := strings.Repeat("题", maxMetaRunes+100)
	if got := sanitizeMetaValue(long); len([]rune(got)) != maxMetaRunes {
		t.Errorf("truncation: got %d runes, want %d", len([]rune(got)), maxMetaRunes)
	}
	// A leading dash / equals sign is safe: the value rides inside one
	// argv element "title=<value>", never through a shell.
	if got := sanitizeMetaValue("-x=y"); got != "-x=y" {
		t.Errorf("dash/equals must survive: %q", got)
	}
}

func TestBuildMetadataArgs(t *testing.T) {
	join := func(args []string) string { return strings.Join(args, " ") }

	// mp4 with real video + previous cover: old cover (0:2) dropped,
	// video kept, new cover is output video index 1.
	streams := []probeStream{
		{Index: 0, CodecType: "audio"},
		{Index: 1, CodecType: "video"},
		{Index: 2, CodecType: "video"},
	}
	streams[2].Disposition.AttachedPic = 1
	got := join(buildMetadataArgs("in.mp4", ".mp4", "T", "A", "c.png", streams, true))
	for _, want := range []string{"-map 0:0", "-map 0:1", "-map 1:v:0", "-c copy",
		"-disposition:v:1 attached_pic", "-metadata title=T", "-metadata artist=A",
		"-movflags +faststart"} {
		if !strings.Contains(got, want) {
			t.Errorf("mp4 cover args %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "-map 0:2") {
		t.Errorf("previous cover must be dropped: %q", got)
	}

	// mp3 with cover: audio only + cover at v:0, ID3v2.3.
	got = join(buildMetadataArgs("in.mp3", ".mp3", "T", "", "c.jpg", nil, true))
	for _, want := range []string{"-map 0:a:0", "-map 1:v:0", "-disposition:v:0 attached_pic",
		"-id3v2_version 3", "-metadata title=T"} {
		if !strings.Contains(got, want) {
			t.Errorf("mp3 cover args %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "artist=") {
		t.Errorf("empty author must not write artist tag: %q", got)
	}

	// No cover: everything mapped, copied.
	got = join(buildMetadataArgs("in.flac", ".flac", "", "A", "", nil, false))
	if !strings.Contains(got, "-map 0 -c copy") || strings.Contains(got, "attached_pic") {
		t.Errorf("flac no-cover args wrong: %q", got)
	}
}

func TestExtractAudioFormatValidation(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.mp4")
	os.WriteFile(in, []byte("fake"), 0o644)
	tool := &Tool{Path: filepath.Join(dir, "no-such-ffmpeg")}
	ctx := context.Background()

	if err := tool.ExtractAudioFormat(ctx, in, filepath.Join(dir, "o.ogg"), "ogg"); err == nil {
		t.Error("illegal format must error")
	}
	if err := tool.ExtractAudioFormat(ctx, in, filepath.Join(dir, "o.mp3"), "flac"); err == nil {
		t.Error("extension/format mismatch must error")
	}
	if err := tool.ExtractAudioFormat(ctx, in, filepath.Join(dir, "noext"), "mp3"); err == nil {
		t.Error("missing extension must error")
	}
	if err := tool.ExtractAudioFormat(ctx, in, in, "mp4"); err == nil {
		t.Error("in == out must error")
	}
	out := filepath.Join(dir, "o.m4a")
	os.WriteFile(out, []byte("keep"), 0o644)
	if err := tool.ExtractAudioFormat(ctx, in, out, ""); err == nil {
		t.Error("existing out must be refused (default format m4a)")
	}
	if b, _ := os.ReadFile(out); string(b) != "keep" {
		t.Error("existing out overwritten")
	}
	if err := tool.ExtractAudioFormat(ctx, filepath.Join(dir, "missing.mp4"), filepath.Join(dir, "x.mp3"), "mp3"); err == nil {
		t.Error("missing input must error")
	}
}

func TestWriteMetadataValidation(t *testing.T) {
	dir := t.TempDir()
	tool := &Tool{Path: filepath.Join(dir, "no-such-ffmpeg")}
	ctx := context.Background()

	wav := filepath.Join(dir, "a.wav")
	os.WriteFile(wav, []byte("fake"), 0o644)
	if _, err := tool.WriteMetadata(ctx, wav, "T", "A", ""); err == nil {
		t.Error("wav container must be refused")
	}
	mp3 := filepath.Join(dir, "a.mp3")
	os.WriteFile(mp3, []byte("fake"), 0o644)
	if _, err := tool.WriteMetadata(ctx, mp3, "T", "A", filepath.Join(dir, "missing.png")); err == nil {
		t.Error("missing cover must error")
	}
	gif := filepath.Join(dir, "c.gif")
	os.WriteFile(gif, []byte("GIF"), 0o644)
	if _, err := tool.WriteMetadata(ctx, mp3, "T", "A", gif); err == nil {
		t.Error("gif cover must be refused")
	}
	if _, err := tool.WriteMetadata(ctx, mp3, "T", "A", mp3); err == nil {
		t.Error("cover == media must be refused")
	}
	// No-op: nothing requested, file untouched, no ffmpeg needed.
	before, _ := os.ReadFile(mp3)
	outcome, err := tool.WriteMetadata(ctx, mp3, " \n", "", "")
	if err != nil || outcome != MetadataFull {
		t.Errorf("no-op = %v, %v; want full, nil", outcome, err)
	}
	if after, _ := os.ReadFile(mp3); string(after) != string(before) {
		t.Error("no-op must not touch the file")
	}
	// Symlink refused (swap would replace the link, not the target).
	link := filepath.Join(dir, "link.mp3")
	if err := os.Symlink(mp3, link); err == nil {
		if _, err := tool.WriteMetadata(ctx, link, "T", "", ""); err == nil {
			t.Error("symlink media must be refused")
		}
	}
}

// ---- real-ffmpeg tests (skipped when ffmpeg/ffprobe unavailable) ----

func requireFFmpeg(t *testing.T) *Tool {
	t.Helper()
	tool := &Tool{}
	if !tool.Available() {
		t.Skip("ffmpeg not available; parameter-construction tests above still cover arg building")
	}
	if _, err := exec.LookPath("ffprobe"); err != nil {
		t.Skip("ffprobe not available")
	}
	return tool
}

// gen runs ffmpeg to build a fixture; a build without lavfi/libx264
// skips the real-run tests instead of failing them.
func gen(t *testing.T, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ffmpeg", append([]string{"-v", "error", "-y"}, args...)...)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("fixture generation unavailable in this ffmpeg build: %v: %s", err, tail(string(b), 200))
	}
}

func makeAVMP4(t *testing.T, dir string) string {
	t.Helper()
	in := filepath.Join(dir, "in.mp4")
	gen(t, "-f", "lavfi", "-i", "sine=frequency=440:duration=1",
		"-f", "lavfi", "-i", "color=c=red:s=64x64:d=1",
		"-map", "0:a", "-map", "1:v", "-c:a", "aac", "-c:v", "libx264",
		"-pix_fmt", "yuv420p", "-shortest", in)
	return in
}

func makeCover(t *testing.T, dir, name, color string) string {
	t.Helper()
	cover := filepath.Join(dir, name)
	gen(t, "-f", "lavfi", "-i", "color=c="+color+":s=32x32:d=0.04",
		"-frames:v", "1", cover)
	return cover
}

type probeResult struct {
	Streams []struct {
		CodecName   string `json:"codec_name"`
		CodecType   string `json:"codec_type"`
		Disposition struct {
			AttachedPic int `json:"attached_pic"`
		} `json:"disposition"`
	} `json:"streams"`
	Format struct {
		Tags map[string]string `json:"tags"`
	} `json:"format"`
}

func probeFile(t *testing.T, path string) probeResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ffprobe", "-v", "error",
		"-show_entries", "stream=codec_name,codec_type:stream_disposition=attached_pic:format_tags",
		"-of", "json", path)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ffprobe %s: %v", path, err)
	}
	var r probeResult
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("ffprobe json: %v", err)
	}
	// Tag keys are case-insensitive across containers; fold them.
	tags := map[string]string{}
	for k, v := range r.Format.Tags {
		tags[strings.ToLower(k)] = v
	}
	r.Format.Tags = tags
	return r
}

func (r probeResult) audioCodec() string {
	for _, s := range r.Streams {
		if s.CodecType == "audio" {
			return s.CodecName
		}
	}
	return ""
}

func (r probeResult) coverCount() int {
	n := 0
	for _, s := range r.Streams {
		if s.Disposition.AttachedPic != 0 {
			n++
		}
	}
	return n
}

func TestExtractAudioFormatReal(t *testing.T) {
	tool := requireFFmpeg(t)
	dir := t.TempDir()
	in := makeAVMP4(t, dir)
	ctx := context.Background()

	wantCodec := map[string]string{
		FormatM4A: "aac", FormatMP3: "mp3", FormatWAV: "pcm_s16le", FormatFLAC: "flac",
	}
	for format, codec := range wantCodec {
		out := filepath.Join(dir, "out."+format)
		if err := tool.ExtractAudioFormat(ctx, in, out, format); err != nil {
			t.Fatalf("ExtractAudioFormat %s: %v", format, err)
		}
		if got := probeFile(t, out).audioCodec(); got != codec {
			t.Errorf("%s audio codec = %q, want %q", format, got, codec)
		}
	}
	// Default format is m4a.
	def := filepath.Join(dir, "default.m4a")
	if err := tool.ExtractAudioFormat(ctx, in, def, ""); err != nil {
		t.Fatalf("default format: %v", err)
	}
	if got := probeFile(t, def).audioCodec(); got != "aac" {
		t.Errorf("default codec = %q, want aac", got)
	}
}

func TestExtractAudioFormatM4AFallback(t *testing.T) {
	tool := requireFFmpeg(t)
	dir := t.TempDir()
	// MP4 whose audio is MP3: stream copy into m4a is impossible, so
	// the AAC re-encode fallback must produce a valid m4a.
	in := filepath.Join(dir, "mp3audio.mp4")
	gen(t, "-f", "lavfi", "-i", "sine=frequency=440:duration=1",
		"-c:a", "libmp3lame", in)
	out := filepath.Join(dir, "out.m4a")
	if err := tool.ExtractAudioFormat(context.Background(), in, out, FormatM4A); err != nil {
		t.Fatalf("m4a fallback: %v", err)
	}
	if got := probeFile(t, out).audioCodec(); got != "aac" {
		t.Errorf("fallback codec = %q, want aac", got)
	}
}

func TestWriteMetadataReal(t *testing.T) {
	tool := requireFFmpeg(t)
	dir := t.TempDir()
	in := makeAVMP4(t, dir)
	cover := makeCover(t, dir, "cover.png", "blue")
	ctx := context.Background()

	// mp4: tags + cover, real video stream preserved.
	mp4 := filepath.Join(dir, "song.mp4")
	data, _ := os.ReadFile(in)
	os.WriteFile(mp4, data, 0o640)
	outcome, err := tool.WriteMetadata(ctx, mp4, "标题 Title", "作者 Author", cover)
	if err != nil || outcome != MetadataFull {
		t.Fatalf("WriteMetadata mp4 = %v, %v", outcome, err)
	}
	r := probeFile(t, mp4)
	if r.Format.Tags["title"] != "标题 Title" || r.Format.Tags["artist"] != "作者 Author" {
		t.Errorf("mp4 tags = %v", r.Format.Tags)
	}
	if r.coverCount() != 1 {
		t.Errorf("mp4 cover streams = %d, want 1", r.coverCount())
	}
	video := 0
	for _, s := range r.Streams {
		if s.CodecType == "video" && s.Disposition.AttachedPic == 0 {
			video++
		}
	}
	if video != 1 {
		t.Errorf("mp4 real video streams = %d, want 1", video)
	}
	if fi, _ := os.Stat(mp4); fi.Mode().Perm() != 0o640 {
		t.Errorf("permissions not preserved: %v", fi.Mode().Perm())
	}

	// Rewriting replaces the cover instead of stacking a second one.
	cover2 := makeCover(t, dir, "cover2.jpg", "green")
	if outcome, err := tool.WriteMetadata(ctx, mp4, "新标题", "", cover2); err != nil || outcome != MetadataFull {
		t.Fatalf("WriteMetadata mp4 again = %v, %v", outcome, err)
	}
	r = probeFile(t, mp4)
	if r.coverCount() != 1 || r.Format.Tags["title"] != "新标题" {
		t.Errorf("after rewrite: covers=%d tags=%v", r.coverCount(), r.Format.Tags)
	}
	if r.Format.Tags["artist"] != "作者 Author" {
		t.Errorf("empty author must leave artist unchanged: %v", r.Format.Tags)
	}

	// m4a/mp3/flac via extraction, then tags + cover.
	for _, format := range []string{FormatM4A, FormatMP3, FormatFLAC} {
		out := filepath.Join(dir, "song."+format)
		if err := tool.ExtractAudioFormat(ctx, in, out, format); err != nil {
			t.Fatalf("extract %s: %v", format, err)
		}
		outcome, err := tool.WriteMetadata(ctx, out, "标题", "作者", cover)
		if err != nil || outcome != MetadataFull {
			t.Fatalf("WriteMetadata %s = %v, %v", format, outcome, err)
		}
		r := probeFile(t, out)
		if r.Format.Tags["title"] != "标题" || r.Format.Tags["artist"] != "作者" {
			t.Errorf("%s tags = %v", format, r.Format.Tags)
		}
		if r.coverCount() != 1 {
			t.Errorf("%s cover streams = %d, want 1", format, r.coverCount())
		}
	}
}

func TestWriteMetadataCoverDegraded(t *testing.T) {
	tool := requireFFmpeg(t)
	dir := t.TempDir()
	in := makeAVMP4(t, dir)
	ctx := context.Background()

	out := filepath.Join(dir, "song.m4a")
	if err := tool.ExtractAudioFormat(ctx, in, out, FormatM4A); err != nil {
		t.Fatal(err)
	}
	// A .png that is not an image: passes path checks, ffmpeg refuses
	// it, so the write must degrade to tags-only, not fail.
	badCover := filepath.Join(dir, "bad.png")
	os.WriteFile(badCover, []byte("not an image at all"), 0o644)
	outcome, err := tool.WriteMetadata(ctx, out, "标题", "作者", badCover)
	if err != nil {
		t.Fatalf("degraded write must not error: %v", err)
	}
	if outcome != MetadataCoverDegraded {
		t.Fatalf("outcome = %v, want cover-degraded", outcome)
	}
	r := probeFile(t, out)
	if r.Format.Tags["title"] != "标题" || r.coverCount() != 0 || r.audioCodec() != "aac" {
		t.Errorf("degraded result wrong: tags=%v covers=%d codec=%q",
			r.Format.Tags, r.coverCount(), r.audioCodec())
	}
}

func TestWriteMetadataFailureKeepsOriginal(t *testing.T) {
	tool := requireFFmpeg(t)
	dir := t.TempDir()
	// Corrupt media: both attempts fail, original bytes must survive.
	bad := filepath.Join(dir, "bad.mp3")
	orig := []byte("definitely not mp3 data, just bytes")
	os.WriteFile(bad, orig, 0o644)
	cover := makeCover(t, dir, "cover.png", "blue")
	if _, err := tool.WriteMetadata(context.Background(), bad, "标题", "作者", cover); err == nil {
		t.Fatal("corrupt media must error")
	}
	if after, _ := os.ReadFile(bad); string(after) != string(orig) {
		t.Error("original file modified on failure")
	}
	// No temp/backup litter left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".wcd-") {
			t.Errorf("temp litter left behind: %s", e.Name())
		}
	}
}
