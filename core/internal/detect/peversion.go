package detect

// Pure-Go PE version-resource parsing (VS_VERSIONINFO). The previous
// Windows implementation shelled out to
// `powershell -Command "(Get-Item -LiteralPath $args[0])..." <path>`;
// powershell.exe -Command does not populate $args from trailing
// arguments, so the path never arrived and the version always came
// back empty ("已安装（版本未知）" on real machines). Parsing the
// resource directly removes the PowerShell dependency entirely and is
// testable on any OS with synthetic PE bytes.

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"unicode/utf16"
)

const (
	rtVersion        = 16 // RT_VERSION resource type
	maxVersionBlob   = 4 << 20
	maxResourceScan  = 32 << 20
	fixedFileInfoSig = 0xFEEF04BD
)

// peFileVersion returns the FileVersion (else ProductVersion, else the
// fixed file/product version) from a PE executable's version resource,
// or "" when it cannot be established. It never guesses: a value that
// does not look like a version is rejected so the UI light cannot go
// green on garbage.
func peFileVersion(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	return parsePEVersion(f, fi.Size())
}

func parsePEVersion(r io.ReaderAt, size int64) string {
	blobs, scan := peVersionBlobs(r, size)
	for _, b := range blobs {
		if v := versionFromInfoBlob(b); v != "" {
			return v
		}
	}
	// Fallback: some packers/linkers produce resource directories our
	// walker cannot follow. Scan the resource section (never the whole
	// file) for the VS_VERSIONINFO signature and parse from there;
	// the structure is self-describing, so this is still exact.
	if len(scan) > 0 {
		if v := versionFromScan(scan); v != "" {
			return v
		}
	}
	return ""
}

func readAt(r io.ReaderAt, off, n int64) ([]byte, bool) {
	if off < 0 || n < 0 || off+n > 1<<62 {
		return nil, false
	}
	b := make([]byte, n)
	if _, err := r.ReadAt(b, off); err != nil {
		return nil, false
	}
	return b, true
}

type peSection struct {
	vaddr, vsize, rawPtr, rawSize uint32
}

// peVersionBlobs walks DOS header -> PE header -> resource directory
// (type RT_VERSION -> name -> language -> data entry) and returns the
// version blobs plus the raw resource-section bytes for the scan
// fallback. Any structural inconsistency yields no blobs.
func peVersionBlobs(r io.ReaderAt, size int64) (blobs [][]byte, scan []byte) {
	dos, ok := readAt(r, 0, 64)
	if !ok || dos[0] != 'M' || dos[1] != 'Z' {
		return nil, nil
	}
	peOff := int64(binary.LittleEndian.Uint32(dos[0x3c:]))
	if peOff <= 0 || peOff+24 > size {
		return nil, nil
	}
	hdr, ok := readAt(r, peOff, 24)
	if !ok || string(hdr[:4]) != "PE\x00\x00" {
		return nil, nil
	}
	numSections := int(binary.LittleEndian.Uint16(hdr[6:]))
	optSize := int64(binary.LittleEndian.Uint16(hdr[20:]))
	if numSections <= 0 || numSections > 96 || optSize < 96 {
		return nil, nil
	}
	opt, ok := readAt(r, peOff+24, optSize)
	if !ok {
		return nil, nil
	}
	var numRvaOff, dirsOff int
	switch magic := binary.LittleEndian.Uint16(opt); magic {
	case 0x10b: // PE32
		numRvaOff, dirsOff = 92, 96
	case 0x20b: // PE32+
		numRvaOff, dirsOff = 108, 112
	default:
		return nil, nil
	}
	if optSize < int64(dirsOff+3*8) ||
		binary.LittleEndian.Uint32(opt[numRvaOff:]) <= 2 {
		return nil, nil
	}
	resRVA := binary.LittleEndian.Uint32(opt[dirsOff+2*8:])
	resSize := binary.LittleEndian.Uint32(opt[dirsOff+2*8+4:])
	if resRVA == 0 || resSize == 0 {
		return nil, nil
	}
	sizeHeaders := binary.LittleEndian.Uint32(opt[60:])

	secBytes, ok := readAt(r, peOff+24+optSize, int64(numSections*40))
	if !ok {
		return nil, nil
	}
	var sections []peSection
	for i := 0; i < numSections; i++ {
		s := secBytes[i*40:]
		sections = append(sections, peSection{
			vsize:   binary.LittleEndian.Uint32(s[8:]),
			vaddr:   binary.LittleEndian.Uint32(s[12:]),
			rawSize: binary.LittleEndian.Uint32(s[16:]),
			rawPtr:  binary.LittleEndian.Uint32(s[20:]),
		})
	}
	rvaToOff := func(rva uint32) (int64, bool) {
		if rva < sizeHeaders && int64(rva) < size {
			return int64(rva), true
		}
		for _, s := range sections {
			span := s.vsize
			if s.rawSize > span {
				span = s.rawSize
			}
			if rva >= s.vaddr && rva < s.vaddr+span {
				off := int64(s.rawPtr) + int64(rva-s.vaddr)
				if off < size {
					return off, true
				}
				return 0, false
			}
		}
		return 0, false
	}
	resOff, ok := rvaToOff(resRVA)
	if !ok {
		return nil, nil
	}
	// Resource-section bytes for the signature-scan fallback.
	for _, s := range sections {
		if resRVA >= s.vaddr && resRVA < s.vaddr+max(s.vsize, s.rawSize) {
			n := int64(s.rawSize)
			if n > maxResourceScan {
				n = maxResourceScan
			}
			if int64(s.rawPtr)+n > size {
				n = size - int64(s.rawPtr)
			}
			if n > 0 {
				scan, _ = readAt(r, int64(s.rawPtr), n)
			}
			break
		}
	}

	type resEntry struct {
		id     uint32
		isDir  bool
		target int64 // file offset, relative to resource start resolved
	}
	readDir := func(off int64) []resEntry {
		head, ok := readAt(r, off, 16)
		if !ok {
			return nil
		}
		count := int(binary.LittleEndian.Uint16(head[12:])) +
			int(binary.LittleEndian.Uint16(head[14:]))
		if count <= 0 || count > 512 {
			return nil
		}
		raw, ok := readAt(r, off+16, int64(count*8))
		if !ok {
			return nil
		}
		var out []resEntry
		for i := 0; i < count; i++ {
			e := raw[i*8:]
			name := binary.LittleEndian.Uint32(e)
			target := binary.LittleEndian.Uint32(e[4:])
			out = append(out, resEntry{
				id:     name & 0x7fffffff,
				isDir:  target&0x80000000 != 0,
				target: resOff + int64(target&0x7fffffff),
			})
		}
		return out
	}
	for _, typeEntry := range readDir(resOff) {
		if typeEntry.id != rtVersion || !typeEntry.isDir {
			continue
		}
		for _, nameEntry := range readDir(typeEntry.target) {
			if !nameEntry.isDir {
				continue
			}
			for _, langEntry := range readDir(nameEntry.target) {
				if langEntry.isDir || len(blobs) >= 8 {
					continue
				}
				dataEntry, ok := readAt(r, langEntry.target, 16)
				if !ok {
					continue
				}
				dataRVA := binary.LittleEndian.Uint32(dataEntry)
				dataSize := int64(binary.LittleEndian.Uint32(dataEntry[4:]))
				if dataSize <= 0 || dataSize > maxVersionBlob {
					continue
				}
				off, ok := rvaToOff(dataRVA)
				if !ok || off+dataSize > size {
					continue
				}
				if blob, ok := readAt(r, off, dataSize); ok {
					blobs = append(blobs, blob)
				}
			}
		}
	}
	return blobs, scan
}

var versionInfoKeyUTF16 = utf16Bytes("VS_VERSION_INFO")

func utf16Bytes(s string) []byte {
	b := make([]byte, 0, len(s)*2)
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// versionFromScan finds VS_VERSIONINFO signatures in raw resource
// bytes. The node header (wLength/wValueLength/wType) is the 6 bytes
// immediately before the key.
func versionFromScan(scan []byte) string {
	for i := 6; i+len(versionInfoKeyUTF16) <= len(scan); {
		j := bytes.Index(scan[i:], versionInfoKeyUTF16)
		if j < 0 {
			return ""
		}
		start := i + j - 6
		if v := versionFromInfoBlob(scan[start:]); v != "" {
			return v
		}
		i = i + j + 2
	}
	return ""
}

// versionFromInfoBlob parses one VS_VERSIONINFO structure and picks
// FileVersion > ProductVersion > fixed file version > fixed product
// version. Returns "" for anything unparseable or implausible.
func versionFromInfoBlob(b []byte) string {
	stringsMap, fixedFile, fixedProd := parseVersionInfo(b)
	for _, cand := range []string{
		stringsMap["FileVersion"], stringsMap["ProductVersion"],
		fixedFile, fixedProd,
	} {
		if v := cleanVersion(cand); v != "" {
			return v
		}
	}
	return ""
}

type versionNodeKind int

const (
	nodeRoot versionNodeKind = iota
	nodeStringFileInfo
	nodeStringTable
	nodeVarFileInfo
	nodeString
	nodeUnknown
)

// parseVersionInfo walks the VS_VERSIONINFO tree. All offsets and
// DWORD alignment are relative to the start of b. Lengths are clamped
// to the parent node; malformed nodes stop that branch, never panic.
func parseVersionInfo(b []byte) (strs map[string]string, fixedFile, fixedProd string) {
	strs = map[string]string{}
	nodes := 0
	var walk func(off, end int, kind versionNodeKind, depth int)
	walk = func(off, end int, kind versionNodeKind, depth int) {
		if depth > 6 || nodes > 512 || off+6 > end || off+6 > len(b) {
			return
		}
		nodes++
		length := int(binary.LittleEndian.Uint16(b[off:]))
		valueLen := int(binary.LittleEndian.Uint16(b[off+2:]))
		if length < 6 {
			return
		}
		nodeEnd := off + length
		if nodeEnd > end {
			nodeEnd = end
		}
		if nodeEnd > len(b) {
			nodeEnd = len(b)
		}
		key, headerEnd := utf16ZAt(b, off+6, nodeEnd)
		if key == "" {
			return
		}
		valueOff := align4(headerEnd)
		var childrenOff int
		var childKind versionNodeKind
		switch kind {
		case nodeRoot:
			if key != "VS_VERSION_INFO" && key != "VS_VERSIONINFO" {
				return
			}
			// Value is VS_FIXEDFILEINFO (52 bytes; wValueLength is
			// its byte length per spec, but tolerate word counts).
			if valueOff+52 <= nodeEnd &&
				binary.LittleEndian.Uint32(b[valueOff:]) == fixedFileInfoSig {
				fixedFile = fixedVersion(b[valueOff+8:])
				fixedProd = fixedVersion(b[valueOff+16:])
			}
			span := valueLen
			if valueLen == 0 {
				span = 0
			} else if span < 52 {
				span = 52
			}
			childrenOff = align4(valueOff + span)
			childKind = nodeUnknown // resolved per child key below
		case nodeStringFileInfo:
			childrenOff, childKind = valueOff, nodeStringTable
		case nodeStringTable:
			childrenOff, childKind = valueOff, nodeString
		case nodeString:
			// A String: value is valueLen UTF-16 code units.
			if _, dup := strs[key]; !dup {
				strs[key] = utf16ValueAt(b, valueOff, valueLen, nodeEnd)
			}
			return
		default:
			// VarFileInfo / unknown shapes: nothing needed inside.
			return
		}
		for child := childrenOff; child+6 <= nodeEnd; {
			childLen := int(binary.LittleEndian.Uint16(b[child:]))
			if childLen < 6 {
				break
			}
			ck := childKind
			if kind == nodeRoot {
				// Let the child's own key decide its kind.
				ck = nodeUnknown
				if childKey, _ := utf16ZAt(b, child+6, nodeEnd); childKey == "StringFileInfo" {
					ck = nodeStringFileInfo
				} else if childKey == "VarFileInfo" {
					ck = nodeVarFileInfo
				}
			}
			walk(child, nodeEnd, ck, depth+1)
			next := align4(child + childLen)
			if next <= child {
				break
			}
			child = next
		}
	}
	walk(0, len(b), nodeRoot, 0)
	return strs, fixedFile, fixedProd
}

func align4(x int) int { return (x + 3) &^ 3 }

// utf16ZAt decodes a NUL-terminated UTF-16LE string at off, bounded by
// end. Returns the string and the offset just past the terminator.
func utf16ZAt(b []byte, off, end int) (string, int) {
	var units []uint16
	for p := off; p+2 <= end && p+2 <= len(b); p += 2 {
		u := binary.LittleEndian.Uint16(b[p:])
		if u == 0 {
			return string(utf16.Decode(units)), p + 2
		}
		units = append(units, u)
		if len(units) > 256 {
			return "", p
		}
	}
	return "", end
}

// utf16ValueAt decodes valueLen UTF-16 code units at off (some
// producers count the terminating NUL, some do not; both are trimmed).
func utf16ValueAt(b []byte, off, valueLen, end int) string {
	var units []uint16
	for i := 0; i < valueLen; i++ {
		p := off + i*2
		if p+2 > end || p+2 > len(b) {
			break
		}
		units = append(units, binary.LittleEndian.Uint16(b[p:]))
	}
	return strings.Trim(string(utf16.Decode(units)), "\x00 \t\r\n")
}

// fixedVersion formats a VS_FIXEDFILEINFO version dword pair
// (MS then LS, each hi/lo 16-bit) as a.b.c.d; 0.0.0.0 yields "".
func fixedVersion(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	ms := binary.LittleEndian.Uint32(b)
	ls := binary.LittleEndian.Uint32(b[4:])
	if ms == 0 && ls == 0 {
		return ""
	}
	return itoa(int(ms>>16)) + "." + itoa(int(ms&0xffff)) + "." +
		itoa(int(ls>>16)) + "." + itoa(int(ls&0xffff))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// cleanVersion validates a candidate version string. It accepts the
// shapes real installers write ("4.1.2.17", "4,1,2,17", "4.1.2-beta")
// and rejects empty, all-zero, or garbage values so a non-empty result
// is always a plausible version. Comma-separated numerics are
// normalized to dotted form for display.
func cleanVersion(s string) string {
	s = strings.Trim(s, "\x00 \t\r\n")
	if s == "" || len(s) > 64 || s[0] < '0' || s[0] > '9' {
		return ""
	}
	hasDigit, allZero := false, true
	numericOnly := true
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
			if c != '0' {
				allZero = false
			}
		case c == '.' || c == ',':
		case c == '-' || c == '+' || c == '_' || c == ' ' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			numericOnly = false
		default:
			return ""
		}
	}
	if !hasDigit || allZero {
		return ""
	}
	if numericOnly {
		s = strings.ReplaceAll(s, ",", ".")
	}
	return s
}
