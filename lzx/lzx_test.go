//nolint:funlen
package lzx_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bengarrett/library/lzx"
)

const (
	sigSize       = 10
	hdrSize       = 31
	offUnpacked   = 2
	offPacked     = 6
	offMode       = 11
	offFlags      = 12
	offCommentLen = 14
	offDate       = 18
	offDataCRC    = 22
	offHdrCRC     = 26
	offNameLen    = 30
	flagMerged    = 0x01
	modeRaw       = 1
)

type testMember struct {
	name     string
	comment  string
	method   byte
	data     []byte
	unpacked uint32
	crc      uint32
	date     uint32
}

func buildTestMember(m testMember) []byte {
	var hdr [hdrSize]byte
	binary.LittleEndian.PutUint32(hdr[offUnpacked:], m.unpacked)
	binary.LittleEndian.PutUint32(hdr[offPacked:], uint32(min(len(m.data), math.MaxUint32)))
	hdr[offMode] = m.method
	hdr[offCommentLen] = byte(min(len(m.comment), math.MaxUint8))
	binary.LittleEndian.PutUint32(hdr[offDate:], m.date)
	binary.LittleEndian.PutUint32(hdr[offDataCRC:], m.crc)
	hdr[offNameLen] = byte(min(len(m.name), math.MaxUint8))

	h := crc32.NewIEEE()
	_, _ = h.Write(hdr[:])
	_, _ = h.Write([]byte(m.name))
	if len(m.comment) > 0 {
		_, _ = h.Write([]byte(m.comment))
	}
	binary.LittleEndian.PutUint32(hdr[offHdrCRC:], h.Sum32())

	var buf bytes.Buffer
	buf.Write(hdr[:])
	buf.WriteString(m.name)
	buf.WriteString(m.comment)
	buf.Write(m.data)
	return buf.Bytes()
}

func buildTestArchive(members ...[]byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{'L', 'Z', 'X', 0, 0, 0, 0, 0, 0, 0})
	for _, m := range members {
		buf.Write(m)
	}
	return buf.Bytes()
}

func encodeTestDate(day, month, yearOffset, hour, minute, sec uint32) uint32 {
	return (day << 27) | ((month - 1) << 23) | (yearOffset << 17) | (hour << 12) | (minute << 6) | sec
}

func TestStoredArchive(t *testing.T) {
	t.Parallel()

	payload := []byte("hello from a stored LZX archive")
	crc := crc32.ChecksumIEEE(payload)
	rawDate := encodeTestDate(15, 6, 25, 12, 30, 45) // 1995-06-15 12:30:45 UTC

	dir := buildTestMember(testMember{
		name:     "docs/",
		comment:  "",
		method:   lzx.MethodStore,
		data:     nil,
		unpacked: 0,
		crc:      0,
		date:     0,
	})
	file := buildTestMember(testMember{
		name:     "docs\\hello.txt",
		comment:  "sample note",
		method:   lzx.MethodStore,
		data:     payload,
		unpacked: uint32(min(len(payload), math.MaxUint32)),
		crc:      crc,
		date:     rawDate,
	})
	archive := buildTestArchive(dir, file)

	r, err := lzx.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}
	if len(r.File) != 2 {
		t.Fatalf("got %d files, want 2", len(r.File))
	}
	if !r.File[0].IsDir {
		t.Fatal("expected first entry to be a directory")
	}

	f := r.File[1]
	if f.Name != "docs/hello.txt" {
		t.Fatalf("got name %q, want %q", f.Name, "docs/hello.txt")
	}
	if f.Comment != "sample note" {
		t.Fatalf("got comment %q, want %q", f.Comment, "sample note")
	}
	wantTime := time.Date(1995, time.June, 15, 12, 30, 45, 0, time.UTC)
	if !f.Modified.Equal(wantTime) {
		t.Fatalf("got time %v, want %v", f.Modified, wantTime)
	}

	rc, err := f.Open()
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()

	payload := []byte("bad crc")
	payloadLen := uint32(min(len(payload), math.MaxUint32))
	badCRC := buildTestArchive(buildTestMember(testMember{
		name:     "a.txt",
		comment:  "",
		method:   lzx.MethodStore,
		data:     payload,
		unpacked: payloadLen,
		crc:      0xDEADBEEF,
		date:     0,
	}))
	r, err := lzx.NewReader(bytes.NewReader(badCRC), int64(len(badCRC)))
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}
	_, err = r.File[0].Open()
	if !errors.Is(err, lzx.ErrCRCMismatch) {
		t.Fatalf("got %v, want ErrCRCMismatch", err)
	}

	badMethod := buildTestArchive(buildTestMember(testMember{
		name:     "b.txt",
		comment:  "",
		method:   99,
		data:     payload,
		unpacked: payloadLen,
		crc:      0,
		date:     0,
	}))
	r, err = lzx.NewReader(bytes.NewReader(badMethod), int64(len(badMethod)))
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}
	_, err = r.File[0].Open()
	if !errors.Is(err, lzx.ErrMethod) {
		t.Fatalf("got %v, want ErrMethod", err)
	}

	badHdrCRC := buildTestArchive(buildTestMember(testMember{
		name:     "c.txt",
		comment:  "",
		method:   lzx.MethodStore,
		data:     payload,
		unpacked: payloadLen,
		crc:      0,
		date:     0,
	}))
	badHdrCRC[sigSize+offHdrCRC] ^= 0xFF
	_, err = lzx.NewReader(bytes.NewReader(badHdrCRC), int64(len(badHdrCRC)))
	if !errors.Is(err, lzx.ErrCRCMismatch) {
		t.Fatalf("got %v, want ErrCRCMismatch", err)
	}

	merged := buildTestMember(testMember{
		name:     "d.txt",
		comment:  "",
		method:   lzx.MethodNormal,
		data:     nil,
		unpacked: 10,
		crc:      0,
		date:     0,
	})
	merged[offFlags] = flagMerged
	binary.LittleEndian.PutUint32(merged[offHdrCRC:], 0)
	unlinked := buildTestArchive(merged)
	_, err = lzx.NewReader(bytes.NewReader(unlinked), int64(len(unlinked)))
	if !errors.Is(err, lzx.ErrFormat) {
		t.Fatalf("got %v, want ErrFormat", err)
	}
}

func TestExtractAll(t *testing.T) {
	t.Parallel()

	payload := []byte("extracted content")
	payloadLen := uint32(min(len(payload), math.MaxUint32))
	archive := buildTestArchive(buildTestMember(testMember{
		name:     "note.txt",
		comment:  "",
		method:   lzx.MethodStore,
		data:     payload,
		unpacked: payloadLen,
		crc:      crc32.ChecksumIEEE(payload),
		date:     0,
	}))
	r, err := lzx.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}

	dst := t.TempDir()
	err = r.ExtractAll(dst)
	if err != nil {
		t.Fatalf("ExtractAll failed: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(dst, "note.txt"))
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
}

type lzxBitWriter struct {
	data []byte
	buf  uint32
	bits int
}

func (w *lzxBitWriter) writeBits(val uint32, n int) {
	w.buf |= (val & ((1 << n) - 1)) << w.bits
	w.bits += n
	for w.bits >= 16 {
		word := uint16(w.buf & 0xFFFF)
		w.data = append(w.data, byte((word>>8)&0xFF), byte(word&0xFF))
		w.buf >>= 16
		w.bits -= 16
	}
}

func (w *lzxBitWriter) flush() []byte {
	if w.bits > 0 {
		word := uint16(w.buf & 0xFFFF)
		w.data = append(w.data, byte((word>>8)&0xFF), byte(word&0xFF))
		w.buf = 0
		w.bits = 0
	}
	return w.data
}

func encodeUncompressedBlock(payload []byte) []byte {
	var bw lzxBitWriter
	bw.writeBits(modeRaw, 3)
	n := uint32(min(len(payload), math.MaxUint32))
	bw.writeBits((n>>16)&0xFF, 8)
	bw.writeBits((n>>8)&0xFF, 8)
	bw.writeBits(n&0xFF, 8)
	for _, b := range payload {
		bw.writeBits(uint32(b), 8)
	}
	return bw.flush()
}

func TestNormalUncompressed(t *testing.T) {
	t.Parallel()

	payload := []byte("hello from a mode 2 uncompressed block")
	packed := encodeUncompressedBlock(payload)
	payloadLen := uint32(min(len(payload), math.MaxUint32))
	member := buildTestMember(testMember{
		name:     "mode2.txt",
		comment:  "",
		method:   lzx.MethodNormal,
		data:     packed,
		unpacked: payloadLen,
		crc:      crc32.ChecksumIEEE(payload),
		date:     0,
	})
	archive := buildTestArchive(member)
	r, err := lzx.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}

	rc, err := r.File[0].Open()
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
}

func TestInvalidArchive(t *testing.T) {
	t.Parallel()

	_, err := lzx.NewReader(bytes.NewReader([]byte("not an lzx")), 10)
	if err == nil {
		t.Fatal("expected error for invalid archive")
	}
}

func TestOpenReader(t *testing.T) {
	t.Parallel()

	payload := []byte("open reader content")
	payloadLen := uint32(min(len(payload), math.MaxUint32))
	archive := buildTestArchive(buildTestMember(testMember{
		name:     "open.txt",
		comment:  "",
		method:   lzx.MethodStore,
		data:     payload,
		unpacked: payloadLen,
		crc:      crc32.ChecksumIEEE(payload),
		date:     0,
	}))

	path := filepath.Join(t.TempDir(), "sample.lzx")
	err := os.WriteFile(path, archive, 0o600)
	if err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	rc, err := lzx.OpenReader(path)
	if err != nil {
		t.Fatalf("OpenReader failed: %v", err)
	}
	defer rc.Close()

	if len(rc.File) != 1 {
		t.Fatalf("got %d files, want 1", len(rc.File))
	}

	r, err := rc.File[0].Open()
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer r.Close()

	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
}

func TestMergedStream(t *testing.T) {
	t.Parallel()

	part1 := []byte("first-")
	part2 := []byte("second")
	combined := append(append([]byte{}, part1...), part2...)
	packed := encodeUncompressedBlock(combined)

	m1 := buildTestMember(testMember{
		name:     "one.txt",
		comment:  "",
		method:   lzx.MethodNormal,
		data:     nil,
		unpacked: uint32(min(len(part1), math.MaxUint32)),
		crc:      crc32.ChecksumIEEE(part1),
		date:     0,
	})
	m1[offFlags] = flagMerged
	binary.LittleEndian.PutUint32(m1[offHdrCRC:], 0)

	m2 := buildTestMember(testMember{
		name:     "two.txt",
		comment:  "",
		method:   lzx.MethodNormal,
		data:     packed,
		unpacked: uint32(min(len(part2), math.MaxUint32)),
		crc:      crc32.ChecksumIEEE(part2),
		date:     0,
	})
	m2[offFlags] = flagMerged
	binary.LittleEndian.PutUint32(m2[offHdrCRC:], 0)

	archive := buildTestArchive(m1, m2)
	r, err := lzx.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}

	for i, want := range [][]byte{part1, part2} {
		rc, err := r.File[i].Open()
		if err != nil {
			t.Fatalf("Open(%d) failed: %v", i, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%d) failed: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("file %d: got %q, want %q", i, got, want)
		}
	}
}
