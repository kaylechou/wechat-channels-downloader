package detect

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
)

// Synthetic VS_VERSIONINFO / PE builders. These prove parsing only;
// a real Weixin.exe on Windows remains the final verification.

func utf16z(s string) []byte {
	b := utf16Bytes(s)
	return append(b, 0, 0)
}

// padNode pads a node body (which follows the 6-byte node header) so
// the next field starts on a DWORD boundary relative to the node
// start, as the VS_VERSIONINFO format requires.
func padNode(b []byte) []byte {
	for (6+len(b))%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// versionNode builds one VS_VERSIONINFO tree node: wLength,
// wValueLength, wType, UTF-16 key, padding, value, padding, children.
func versionNode(key string, value []byte, valueLen int, children ...[]byte) []byte {
	body := utf16z(key)
	body = padNode(body)
	body = append(body, value...)
	if len(children) > 0 {
		body = padNode(body)
		for i, c := range children {
			if i > 0 {
				body = padNode(body)
			}
			body = append(body, c...)
		}
	}
	out := make([]byte, 6)
	binary.LittleEndian.PutUint16(out[0:], uint16(6+len(body)))
	binary.LittleEndian.PutUint16(out[2:], uint16(valueLen))
	binary.LittleEndian.PutUint16(out[4:], 1) // text
	return append(out, body...)
}

func stringNode(key, value string, countNUL bool) []byte {
	v := utf16z(value)
	n := len(utf16.Encode([]rune(value)))
	if countNUL {
		n++
	}
	return versionNode(key, v, n)
}

func fixedFileInfo(fileVer, prodVer [4]uint16) []byte {
	b := make([]byte, 52)
	binary.LittleEndian.PutUint32(b[0:], fixedFileInfoSig)
	put := func(off int, v [4]uint16) {
		binary.LittleEndian.PutUint32(b[off:], uint32(v[0])<<16|uint32(v[1]))
		binary.LittleEndian.PutUint32(b[off+4:], uint32(v[2])<<16|uint32(v[3]))
	}
	put(8, fileVer)
	put(16, prodVer)
	return b
}

func versionInfoBlob(strings map[string]string, fixedFile, fixedProd [4]uint16) []byte {
	var stringNodes [][]byte
	for _, k := range []string{"CompanyName", "FileVersion", "ProductVersion"} {
		if v, ok := strings[k]; ok {
			// Alternate NUL-counting conventions between entries.
			stringNodes = append(stringNodes, stringNode(k, v, k == "FileVersion"))
		}
	}
	table := versionNode("040904b0", nil, 0, stringNodes...)
	sfi := versionNode("StringFileInfo", nil, 0, table)
	varNode := versionNode("Translation", []byte{0x09, 0x04, 0xb0, 0x04}, 4)
	vfi := versionNode("VarFileInfo", nil, 0, varNode)
	return versionNode("VS_VERSION_INFO",
		fixedFileInfo(fixedFile, fixedProd), 52, sfi, vfi)
}

// buildPE wraps a version blob in a minimal PE32/PE32+ with one .rsrc
// section: type RT_VERSION -> name 1 -> language 0x409 -> data entry.
func buildPE(t *testing.T, blob []byte, plus bool) []byte {
	t.Helper()
	// Resource layout: root dir(16+8) name dir(16+8) lang dir(16+8)
	// data entry(16) blob.
	const resRVA = 0x1000
	res := make([]byte, 88)
	dir := func(off int, id uint32, target uint32) {
		binary.LittleEndian.PutUint16(res[off+14:], 1) // one ID entry
		binary.LittleEndian.PutUint32(res[off+16:], id)
		binary.LittleEndian.PutUint32(res[off+20:], target)
	}
	dir(0, rtVersion, 0x80000000|24)
	dir(24, 1, 0x80000000|48)
	dir(48, 0x409, 72)
	binary.LittleEndian.PutUint32(res[72:], resRVA+88)
	binary.LittleEndian.PutUint32(res[76:], uint32(len(blob)))
	res = append(res, blob...)

	optSize := 224
	magic := uint16(0x10b)
	numRvaOff, dirsOff := 92, 96
	if plus {
		optSize, magic, numRvaOff, dirsOff = 240, 0x20b, 108, 112
	}
	const peOff = 128
	headerEnd := peOff + 4 + 20 + optSize + 40
	rawPtr := (headerEnd + 511) &^ 511
	file := make([]byte, rawPtr+len(res))
	file[0], file[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(file[0x3c:], peOff)
	copy(file[peOff:], "PE\x00\x00")
	coff := peOff + 4
	binary.LittleEndian.PutUint16(file[coff+2:], 1) // one section
	binary.LittleEndian.PutUint16(file[coff+16:], uint16(optSize))
	opt := coff + 20
	binary.LittleEndian.PutUint16(file[opt:], magic)
	binary.LittleEndian.PutUint32(file[opt+60:], uint32(rawPtr)) // SizeOfHeaders
	binary.LittleEndian.PutUint32(file[opt+numRvaOff:], 16)
	binary.LittleEndian.PutUint32(file[opt+dirsOff+16:], resRVA)
	binary.LittleEndian.PutUint32(file[opt+dirsOff+20:], uint32(len(res)))
	sec := opt + optSize
	copy(file[sec:], ".rsrc")
	binary.LittleEndian.PutUint32(file[sec+8:], uint32(len(res)))
	binary.LittleEndian.PutUint32(file[sec+12:], resRVA)
	binary.LittleEndian.PutUint32(file[sec+16:], uint32(len(res)))
	binary.LittleEndian.PutUint32(file[sec+20:], uint32(rawPtr))
	copy(file[rawPtr:], res)
	return file
}

func writeTempExe(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "Weixin.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPEFileVersionSynthetic(t *testing.T) {
	blob := versionInfoBlob(map[string]string{
		"CompanyName":    "Tencent",
		"FileVersion":    "4.1.2.17",
		"ProductVersion": "4.1.2.0",
	}, [4]uint16{4, 1, 2, 17}, [4]uint16{4, 1, 2, 0})
	for _, plus := range []bool{true, false} {
		p := writeTempExe(t, buildPE(t, blob, plus))
		if got := peFileVersion(p); got != "4.1.2.17" {
			t.Fatalf("plus=%v: got %q want FileVersion 4.1.2.17", plus, got)
		}
	}
}

func TestPEVersionFallbackOrder(t *testing.T) {
	// No FileVersion string: ProductVersion string wins over fixed.
	blob := versionInfoBlob(map[string]string{
		"ProductVersion": "4,0,9,26",
	}, [4]uint16{9, 9, 9, 9}, [4]uint16{8, 8, 8, 8})
	if got := versionFromInfoBlob(blob); got != "4.0.9.26" {
		t.Fatalf("product string (comma-normalized): got %q", got)
	}
	// No strings at all: fixed file version.
	blob = versionInfoBlob(nil, [4]uint16{4, 1, 0, 5}, [4]uint16{4, 1, 0, 0})
	if got := versionFromInfoBlob(blob); got != "4.1.0.5" {
		t.Fatalf("fixed file version: got %q", got)
	}
	// All-zero FileVersion string is not a version: fall through.
	blob = versionInfoBlob(map[string]string{
		"FileVersion":    "0.0.0.0",
		"ProductVersion": "3.9.12.45",
	}, [4]uint16{}, [4]uint16{})
	if got := versionFromInfoBlob(blob); got != "3.9.12.45" {
		t.Fatalf("zero file version must fall through: got %q", got)
	}
	// Garbage string rejected, fixed used instead.
	blob = versionInfoBlob(map[string]string{
		"FileVersion": "not-a-version!!",
	}, [4]uint16{4, 2, 0, 1}, [4]uint16{})
	if got := versionFromInfoBlob(blob); got != "4.2.0.1" {
		t.Fatalf("garbage must be rejected: got %q", got)
	}
}

func TestPEVersionRejectsNonPEAndTruncated(t *testing.T) {
	if got := peFileVersion(writeTempExe(t, []byte("hello"))); got != "" {
		t.Fatalf("non-PE: got %q", got)
	}
	blob := versionInfoBlob(map[string]string{"FileVersion": "4.1.2.17"},
		[4]uint16{}, [4]uint16{})
	pe := buildPE(t, blob, true)
	if got := peFileVersion(writeTempExe(t, pe[:200])); got != "" {
		t.Fatalf("truncated PE: got %q", got)
	}
	if got := peFileVersion(filepath.Join(t.TempDir(), "missing.exe")); got != "" {
		t.Fatalf("missing file: got %q", got)
	}
	// Corrupt resource directory target: signature scan of the
	// resource section still recovers the exact version.
	broken := buildPE(t, blob, true)
	// Root dir entry target lives in .rsrc at rawPtr; find blob key
	// and damage the bytes before it instead: zero the root dir.
	for i := range broken {
		if broken[i] == '.' && i+5 < len(broken) && string(broken[i:i+5]) == ".rsrc" {
			rawPtr := int(binary.LittleEndian.Uint32(broken[i+20:]))
			for j := 0; j < 24; j++ {
				broken[rawPtr+j] = 0
			}
			break
		}
	}
	if got := peFileVersion(writeTempExe(t, broken)); got != "4.1.2.17" {
		t.Fatalf("scan fallback: got %q", got)
	}
}

func TestCleanVersion(t *testing.T) {
	for in, want := range map[string]string{
		"4.1.2.17":      "4.1.2.17",
		" 4,1,2,17 ":    "4.1.2.17",
		"4.1.2-beta":    "4.1.2-beta",
		"":              "",
		"0.0.0.0":       "",
		"0,0,0,0":       "",
		"unknown":       "",
		"v4.1.2":        "",
		"4.1.2; rm -rf": "",
	} {
		if got := cleanVersion(in); got != want {
			t.Errorf("cleanVersion(%q)=%q want %q", in, got, want)
		}
	}
}
