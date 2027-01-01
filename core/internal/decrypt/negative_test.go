package decrypt

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// DecryptData transforms only the first EncryptedLen bytes and is an
// involution (XOR): decrypting twice restores the input exactly,
// including at the 128KB boundary.
func TestDecryptDataBoundary(t *testing.T) {
	for _, n := range []int{0, 1, 7, 8, EncryptedLen - 1, EncryptedLen, EncryptedLen + 100} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(i * 31)
		}
		orig := append([]byte(nil), data...)
		DecryptData(data, 0xdeadbeef)
		if n > EncryptedLen && !bytes.Equal(data[EncryptedLen:], orig[EncryptedLen:]) {
			t.Fatalf("n=%d: bytes past the encrypted head were touched", n)
		}
		DecryptData(data, 0xdeadbeef)
		if !bytes.Equal(data, orig) {
			t.Fatalf("n=%d: double decrypt must restore input", n)
		}
	}
	// Key 0 still produces a keystream (seed is all-zero, not identity):
	// the head must change, so a zero decodeKey is not a silent no-op.
	data := bytes.Repeat([]byte{0}, 64)
	DecryptData(data, 0)
	if bytes.Equal(data, make([]byte, 64)) {
		t.Fatal("key 0 must not be an identity transform")
	}
}

func TestRestoreFileNegatives(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "enc.mp4")
	os.WriteFile(src, []byte("0123456789"), 0o644)
	if err := RestoreFile("", filepath.Join(dir, "o.mp4"), 1); err == nil {
		t.Error("empty src must be refused")
	}
	if err := RestoreFile(src, "", 1); err == nil {
		t.Error("empty dst must be refused")
	}
	if err := RestoreFile(filepath.Join(dir, "missing.mp4"), filepath.Join(dir, "o.mp4"), 1); err == nil {
		t.Error("missing src must error")
	}
	if err := RestoreFile(dir, filepath.Join(dir, "o.mp4"), 1); err == nil {
		t.Error("directory src must be refused")
	}
	// dst is an existing directory: refuse, leave it intact.
	dstDir := filepath.Join(dir, "outdir")
	os.Mkdir(dstDir, 0o755)
	if err := RestoreFile(src, dstDir, 1); err == nil {
		t.Error("existing dst directory must be refused")
	}
	if fi, err := os.Stat(dstDir); err != nil || !fi.IsDir() {
		t.Error("dst directory must be untouched")
	}
	// dst in a nonexistent directory errors and leaves no partial file.
	if err := RestoreFile(src, filepath.Join(dir, "nope", "o.mp4"), 1); err == nil {
		t.Error("dst under missing dir must error")
	}
	// No temp litter in dir after failures.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if len(e.Name()) > 13 && e.Name()[:13] == ".wcd-decrypt-" {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

func TestVerifyMP4MoreNegatives(t *testing.T) {
	dir := t.TempDir()
	if err := VerifyMP4(filepath.Join(dir, "missing.mp4")); err == nil {
		t.Error("missing file must error")
	}
	if err := VerifyMP4(dir); err == nil {
		t.Error("directory must error")
	}
	box := func(typ string, size uint32, body []byte) []byte {
		b := make([]byte, 8+len(body))
		binary.BigEndian.PutUint32(b, size)
		copy(b[4:8], typ)
		copy(b[8:], body)
		return b
	}
	ftyp := box("ftyp", 16, []byte("isom\x00\x00\x00\x00"))
	cases := map[string][]byte{
		// Box size smaller than its own header.
		"size-7": append(append([]byte(nil), ftyp...), box("mdat", 7, []byte{1, 2, 3, 4})...),
		"size-2": append(append([]byte(nil), ftyp...), box("mdat", 2, []byte{1, 2, 3, 4})...),
		// ftyp declared larger than the file.
		"ftyp-overrun": box("ftyp", 1<<20, []byte("isom\x00\x00\x00\x00")),
		// Trailing partial header after a complete file.
		"tail-4": append(append(append([]byte(nil), ftyp...),
			box("mdat", 10, []byte{1, 2})...), 0, 0, 0, 9),
		// Blank box type.
		"blank-type": append(append([]byte(nil), ftyp...), box("    ", 10, []byte{1, 2})...),
	}
	for name, data := range cases {
		p := filepath.Join(dir, name+".mp4")
		os.WriteFile(p, data, 0o644)
		if err := VerifyMP4(p); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}
