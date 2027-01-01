package decrypt

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Public vectors (Evil0ctal example, decode_key=2136343393).
func TestKeystreamVectors(t *testing.T) {
	ks := Keystream(2136343393, EncryptedLen)
	cases := []struct {
		off  int
		want string
	}{
		{0, "23766a3699fb876a75d5a232994844ab4000d68b7ccc551740606596bf535525"},
		{2040, "d4dd47152c315d9b07cd2de253c1704f6f5594ad72c92d07"},
		{EncryptedLen - 16, "ec42b0626a79c34877717be3fe41f933"},
	}
	for _, c := range cases {
		want, _ := hex.DecodeString(c.want)
		if !bytes.Equal(ks[c.off:c.off+len(want)], want) {
			t.Errorf("offset %d: got %x want %s", c.off, ks[c.off:c.off+len(want)], c.want)
		}
	}
	if got := hex.EncodeToString(Keystream(0, 32)); got != "9d39247e33776d412af7398005aaa5c744db0150246235479c15f73e62a76ae2" {
		t.Errorf("key=0: %s", got)
	}
	if got := hex.EncodeToString(Keystream(1, 32)); got != "e19ed5d2ca98af2da7a18d07cab39b52a0ab0232d180af1472b36dcf1af5e46f" {
		t.Errorf("key=1: %s", got)
	}
}

func TestDecryptHead(t *testing.T) {
	enc, _ := hex.DecodeString("23766a16ff8ffe1a1ca6cd5f994846ab")
	DecryptData(enc, 2136343393)
	if string(enc[4:8]) != "ftyp" {
		t.Fatalf("expected ftyp, got %x", enc)
	}
}

func TestRestoreFileRefusesSameAndOverwrite(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "enc.mp4")
	orig := bytes.Repeat([]byte{0x5A}, 1016)
	if err := os.WriteFile(src, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RestoreFile(src, src, 42); err == nil {
		t.Fatal("src==dst must be refused")
	}
	got, _ := os.ReadFile(src)
	if !bytes.Equal(got, orig) {
		t.Fatalf("input destroyed by src==dst: %d bytes", len(got))
	}
	// Symlink alias of src as dst is also refused.
	link := filepath.Join(dir, "link.mp4")
	if err := os.Symlink(src, link); err == nil {
		if err := RestoreFile(src, link, 42); err == nil {
			t.Fatal("symlink dst aliasing src must be refused")
		}
	}
	dst := filepath.Join(dir, "out.mp4")
	if err := os.WriteFile(dst, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RestoreFile(src, dst, 42); err == nil {
		t.Fatal("existing dst must not be overwritten")
	}
	got, _ = os.ReadFile(dst)
	if string(got) != "keep me" {
		t.Fatalf("dst overwritten: %q", got)
	}
	// Happy path leaves no temp files.
	dst2 := filepath.Join(dir, "out2.mp4")
	if err := RestoreFile(src, dst2, 42); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".wcd-decrypt-") {
			t.Fatalf("temp file left: %s", e.Name())
		}
	}
}

func TestVerifyMP4Strict(t *testing.T) {
	dir := t.TempDir()
	box := func(typ string, body []byte) []byte {
		b := make([]byte, 8+len(body))
		binary.BigEndian.PutUint32(b, uint32(len(b)))
		copy(b[4:8], typ)
		copy(b[8:], body)
		return b
	}
	good := append(box("ftyp", []byte("isom\x00\x00\x00\x00isom")), box("mdat", []byte{1, 2})...)
	good = append(good, box("moov", []byte{3})...)
	cases := map[string][]byte{
		"good":       good,
		"ftyp-only":  box("ftyp", []byte("isom\x00\x00\x00\x00isom")),
		"truncated":  good[:len(good)-3],
		"spliced":    append(append([]byte(nil), good...), []byte("GARBAGE!")...),
		"bad-brand":  append(box("ftyp", []byte("\x00\x01\x02\x03xxxx")), box("mdat", []byte{1})...),
		"tiny":       []byte("ftyp"),
		"wrong-type": append(box("free", []byte("12345678")), box("mdat", []byte{1})...),
	}
	for name, data := range cases {
		p := filepath.Join(dir, name+".mp4")
		os.WriteFile(p, data, 0o644)
		err := VerifyMP4(p)
		if name == "good" && err != nil {
			t.Errorf("good mp4 rejected: %v", err)
		}
		if name != "good" && err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}

// L-01: largesize values that overflow int64 addition must be rejected,
// not wrap around the bounds check.
func TestVerifyMP4LargesizeOverflow(t *testing.T) {
	dir := t.TempDir()
	box := func(typ string, body []byte) []byte {
		b := make([]byte, 8+len(body))
		binary.BigEndian.PutUint32(b, uint32(len(b)))
		copy(b[4:8], typ)
		copy(b[8:], body)
		return b
	}
	ftyp := box("ftyp", []byte("isom\x00\x00\x00\x00isom"))
	large := func(typ string, largesize uint64, body []byte) []byte {
		b := make([]byte, 16+len(body))
		binary.BigEndian.PutUint32(b, 1)
		copy(b[4:8], typ)
		binary.BigEndian.PutUint64(b[8:16], largesize)
		copy(b[16:], body)
		return b
	}
	cases := map[string][]byte{
		// off>0 here, so off+MaxInt64 would wrap negative pre-fix.
		"maxint64":   append(append([]byte(nil), ftyp...), large("mdat", 0x7fffffffffffffff, []byte{1})...),
		"uint64max":  append(append([]byte(nil), ftyp...), large("mdat", 0xffffffffffffffff, []byte{1})...),
		"sign-flip":  append(append([]byte(nil), ftyp...), large("mdat", 0x8000000000000000, []byte{1})...),
		"too-small":  append(append([]byte(nil), ftyp...), large("mdat", 15, []byte{1})...),
		"exact-fit":  append(append([]byte(nil), ftyp...), large("mdat", 17, []byte{1})...),
		"one-short":  append(append([]byte(nil), ftyp...), large("mdat", 18, []byte{1})...),
		"hdr-trunc":  append(append([]byte(nil), ftyp...), []byte{0, 0, 0, 1, 'm', 'd', 'a', 't', 0, 0}...),
		"zero-toeof": append(append([]byte(nil), ftyp...), box("mdat", []byte{1, 2})...),
	}
	// zero-toeof: rewrite mdat size field to 0 (extends to EOF) - valid.
	cases["zero-toeof"][len(ftyp)+3] = 0
	for name, data := range cases {
		p := filepath.Join(dir, name+".mp4")
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		err := VerifyMP4(p)
		if name == "exact-fit" || name == "zero-toeof" {
			if err != nil {
				t.Errorf("%s must pass: %v", name, err)
			}
		} else if err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
	if got := Keystream(42, -1); got != nil {
		t.Errorf("Keystream(-1) = %v, want nil", got)
	}
	if got := Keystream(42, 0); len(got) != 0 {
		t.Errorf("Keystream(0) len=%d", len(got))
	}
}
