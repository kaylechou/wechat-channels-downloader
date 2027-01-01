// Package decrypt implements the WeChat Channels media decryption:
// the first 128KB of the file are XORed with an ISAAC64 keystream seeded
// by decodeKey (seed[0]=key, rest zero), consumed in reverse block order,
// each 64-bit word emitted big-endian. Verified against public vectors.
package decrypt

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const EncryptedLen = 131072

type isaac64 struct {
	mm  [256]uint64
	r   [256]uint64
	aa  uint64
	bb  uint64
	cc  uint64
	cnt int // next index to consume, counting down from 255
}

func mix(a, b, c, d, e, f, g, h *uint64) {
	*a -= *e
	*f ^= *h >> 9
	*h += *a
	*b -= *f
	*g ^= *a << 9
	*a += *b
	*c -= *g
	*h ^= *b >> 23
	*b += *c
	*d -= *h
	*a ^= *c << 15
	*c += *d
	*e -= *a
	*b ^= *d >> 14
	*d += *e
	*f -= *b
	*c ^= *e << 20
	*e += *f
	*g -= *c
	*d ^= *f >> 17
	*f += *g
	*h -= *d
	*e ^= *g << 14
	*g += *h
}

func newISAAC64(key uint64) *isaac64 {
	s := &isaac64{}
	s.r[0] = key
	const golden = 0x9e3779b97f4a7c13
	a, b, c, d, e, f, g, h := uint64(golden), uint64(golden), uint64(golden), uint64(golden),
		uint64(golden), uint64(golden), uint64(golden), uint64(golden)
	for i := 0; i < 4; i++ {
		mix(&a, &b, &c, &d, &e, &f, &g, &h)
	}
	for pass := 0; pass < 2; pass++ {
		for i := 0; i < 256; i += 8 {
			if pass == 0 {
				a += s.r[i]
				b += s.r[i+1]
				c += s.r[i+2]
				d += s.r[i+3]
				e += s.r[i+4]
				f += s.r[i+5]
				g += s.r[i+6]
				h += s.r[i+7]
			} else {
				a += s.mm[i]
				b += s.mm[i+1]
				c += s.mm[i+2]
				d += s.mm[i+3]
				e += s.mm[i+4]
				f += s.mm[i+5]
				g += s.mm[i+6]
				h += s.mm[i+7]
			}
			mix(&a, &b, &c, &d, &e, &f, &g, &h)
			s.mm[i], s.mm[i+1], s.mm[i+2], s.mm[i+3] = a, b, c, d
			s.mm[i+4], s.mm[i+5], s.mm[i+6], s.mm[i+7] = e, f, g, h
		}
	}
	s.generate()
	s.cnt = 255
	return s
}

func (s *isaac64) generate() {
	s.cc++
	s.bb += s.cc
	for i := 0; i < 256; i++ {
		x := s.mm[i]
		switch i % 4 {
		case 0:
			s.aa = ^(s.aa ^ (s.aa << 21))
		case 1:
			s.aa ^= s.aa >> 5
		case 2:
			s.aa ^= s.aa << 12
		case 3:
			s.aa ^= s.aa >> 33
		}
		s.aa += s.mm[(i+128)%256]
		y := s.aa + s.bb + s.mm[(x>>3)%256]
		s.mm[i] = y
		s.bb = x + s.mm[(y>>11)%256]
		s.r[i] = s.bb
	}
}

func (s *isaac64) nextWord() uint64 {
	if s.cnt < 0 {
		s.generate()
		s.cnt = 255
	}
	w := s.r[s.cnt]
	s.cnt--
	return w
}

// Keystream returns n keystream bytes for the given decodeKey.
func Keystream(key uint64, n int) []byte {
	if n <= 0 {
		return nil
	}
	s := newISAAC64(key)
	out := make([]byte, 0, n)
	var buf [8]byte
	for len(out) < n {
		binary.BigEndian.PutUint64(buf[:], s.nextWord())
		out = append(out, buf[:]...)
	}
	return out[:n]
}

// DecryptData XORs the first min(len(data),128KB) bytes in place.
func DecryptData(data []byte, key uint64) {
	n := len(data)
	if n > EncryptedLen {
		n = EncryptedLen
	}
	ks := Keystream(key, n)
	for i := 0; i < n; i++ {
		data[i] ^= ks[i]
	}
}

// samePath reports whether a and b refer to the same file (by cleaned
// absolute path, symlink resolution, or inode when both exist).
func samePath(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 == nil && err2 == nil && aa == bb {
		return true
	}
	if ra, err := filepath.EvalSymlinks(a); err == nil {
		if rb, err := filepath.EvalSymlinks(b); err == nil && ra == rb {
			return true
		}
	}
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

// RestoreFile decrypts src into dst (streaming; only head is transformed).
// It refuses src==dst and refuses to overwrite an existing dst. Output is
// written to a temp file in dst's directory, fsynced, then linked into
// place (link fails if dst appeared meanwhile), so a failure never leaves
// a truncated/corrupt dst and never destroys the input.
func RestoreFile(src, dst string, key uint64) error {
	if src == "" || dst == "" {
		return fmt.Errorf("输入/输出路径为空")
	}
	if samePath(src, dst) {
		return fmt.Errorf("拒绝原地解密：输入与输出是同一文件 %s", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("输入不是普通文件: %s", src)
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("输出已存在，拒绝覆盖: %s", dst)
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(dst)
	out, err := os.CreateTemp(dir, ".wcd-decrypt-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	cleanup := func(err error) error {
		out.Close()
		os.Remove(tmp)
		return err
	}
	head := make([]byte, EncryptedLen)
	n, err := io.ReadFull(in, head)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return cleanup(err)
	}
	head = head[:n]
	DecryptData(head, key)
	if _, err := out.Write(head); err != nil {
		return cleanup(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		return cleanup(err)
	}
	if err := out.Sync(); err != nil {
		return cleanup(err)
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	// Link is atomic and fails rather than overwriting an existing dst.
	if err := os.Link(tmp, dst); err != nil {
		if os.IsExist(err) {
			os.Remove(tmp)
			return fmt.Errorf("输出已存在，拒绝覆盖: %s", dst)
		}
		// Filesystem without hard links: re-check then rename.
		if _, serr := os.Lstat(dst); serr == nil {
			os.Remove(tmp)
			return fmt.Errorf("输出已存在，拒绝覆盖: %s", dst)
		}
		if rerr := os.Rename(tmp, dst); rerr != nil {
			os.Remove(tmp)
			return rerr
		}
		return nil
	}
	return os.Remove(tmp)
}

// VerifyMP4 checks the ftyp box and walks top-level boxes for sanity:
// box sizes must fit the file and a moov or mdat box must be present.
// This catches spliced/truncated downloads that a bare ftyp check passes.
func VerifyMP4(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()
	if size < 16 {
		return fmt.Errorf("文件太小，不是有效 MP4")
	}
	var off int64
	sawMoovOrMdat := false
	first := true
	// off <= size is the loop invariant; compare against size-off (never
	// off+boxSize) so a largesize near MaxInt64 cannot wrap negative and
	// slip past the bounds check.
	for size-off >= 8 {
		hdr := make([]byte, 8)
		if _, err := f.ReadAt(hdr, off); err != nil {
			return fmt.Errorf("MP4 box 头读取失败: %w", err)
		}
		boxSize := int64(binary.BigEndian.Uint32(hdr[0:4]))
		typ := string(hdr[4:8])
		headerLen := int64(8)
		switch boxSize {
		case 1: // 64-bit largesize
			if size-off < 16 {
				return fmt.Errorf("MP4 largesize 头被截断")
			}
			ext := make([]byte, 8)
			if _, err := f.ReadAt(ext, off+8); err != nil {
				return fmt.Errorf("MP4 largesize 读取失败")
			}
			boxSize = int64(binary.BigEndian.Uint64(ext))
			headerLen = 16
			if boxSize < 16 {
				return fmt.Errorf("MP4 box %q 大小不合法", typ)
			}
		case 0: // extends to EOF (only sane for mdat)
			boxSize = size - off
		default:
			if boxSize < 8 {
				return fmt.Errorf("MP4 box %q 大小不合法: %d", typ, boxSize)
			}
		}
		if boxSize > size-off {
			return fmt.Errorf("MP4 box %q 超出文件尾（疑似截断/拼包）", typ)
		}
		if first {
			if typ != "ftyp" {
				return fmt.Errorf("缺少 ftyp 标记，不是有效 MP4")
			}
			if boxSize < 16 {
				return fmt.Errorf("ftyp box 太小")
			}
			brand := make([]byte, 4)
			if _, err := f.ReadAt(brand, off+headerLen); err != nil {
				return err
			}
			for _, c := range brand {
				if c < 0x20 || c > 0x7e {
					return fmt.Errorf("ftyp major brand 不合法（疑似解密错误）")
				}
			}
			first = false
		}
		if typ == "moov" || typ == "mdat" {
			sawMoovOrMdat = true
		}
		if strings.TrimSpace(typ) == "" {
			return fmt.Errorf("MP4 box 类型为空")
		}
		off += boxSize
	}
	if off != size {
		return fmt.Errorf("MP4 尾部有 %d 字节残余（疑似拼包）", size-off)
	}
	if !sawMoovOrMdat {
		return fmt.Errorf("缺少 moov/mdat，不是完整 MP4")
	}
	return nil
}
