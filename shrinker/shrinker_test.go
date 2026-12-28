package shrinker_test

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/shrinker"
)

const (
	testMZMagic    = 0x5A4D
	testPEMagic    = 0x4550
	testPEOff      = 0x100
	testHdrSize    = 0x400
	testShrOff     = 0x300
	testPEHdrLen   = 0xF4
	testShrPEOff   = 0x20
	testSecEntLen  = 40
	testWordSize   = 4
	testKey        = 0x43534A4A
	testOptHdrSize = 0xE0
	testSizeOfHdr  = 20 + 60
)

func putU16(dst []byte, v uint16) {
	binary.LittleEndian.PutUint16(dst, v)
}

func putU32(dst []byte, v uint32) {
	binary.LittleEndian.PutUint32(dst, v)
}

func clampU16(v int) uint16 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(v)
}

func clampU32(v int) uint32 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

func encodeCBC(src []byte) []byte {
	n := len(src) / testWordSize
	out := make([]byte, len(src))
	key := uint32(testKey)
	for i := range n {
		pos := i * testWordSize
		plain := binary.LittleEndian.Uint32(src[pos : pos+testWordSize])
		enc := plain ^ key
		binary.LittleEndian.PutUint32(out[pos:pos+testWordSize], enc)
		key = enc
	}
	return out
}

func compressRaw(t *testing.T, src []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("flate.NewWriter: %v", err)
	}
	_, err = w.Write(src)
	if err != nil {
		t.Fatalf("flate write: %v", err)
	}
	err = w.Close()
	if err != nil {
		t.Fatalf("flate close: %v", err)
	}
	return buf.Bytes()
}

func buildSections(t *testing.T, secData [][]byte) ([]byte, []byte, [][]byte) {
	t.Helper()
	secs := make([]byte, len(secData)*testSecEntLen)
	var body []byte
	var chunks [][]byte
	for i, s := range secData {
		entry := secs[i*testSecEntLen:]
		copy(entry[0:8], "SEC\x00\x00\x00\x00\x00")
		secLen := clampU32(len(s))
		rawPtr := clampU32(testHdrSize + len(body))
		putU32(entry[8:12], secLen)
		putU32(entry[12:16], clampU32((i+1)*0x1000))
		putU32(entry[16:20], secLen)
		putU32(entry[20:24], rawPtr)
		body = append(body, s...)
		if len(s) > 0 {
			chunks = append(chunks, compressRaw(t, s))
		}
	}
	return secs, body, chunks
}

func buildSHR3(peHdr, secs []byte, chunks [][]byte) []byte {
	var stream []byte
	offs := make([]byte, (len(chunks)+1)*testWordSize)
	for i, c := range chunks {
		stream = append(stream, c...)
		putU32(offs[(i+1)*testWordSize:(i+2)*testWordSize], clampU32(len(stream)))
	}
	encSecs := encodeCBC(secs)
	encOffs := encodeCBC(offs)
	total := testShrPEOff + len(peHdr) + len(encSecs) + 2*testWordSize + len(encOffs) + len(stream)
	shr := make([]byte, 0, total)
	shr = append(shr, "SHR3"...)
	shr = append(shr, make([]byte, testShrPEOff-4)...)
	shr = append(shr, peHdr...)
	shr = append(shr, encSecs...)
	var tblHdr [2 * testWordSize]byte
	putU32(tblHdr[0:4], clampU32(len(chunks)+1))
	shr = append(shr, tblHdr[:]...)
	shr = append(shr, encOffs...)
	shr = append(shr, stream...)
	return shr
}

func makeSyntheticPE(t *testing.T, secData [][]byte) ([]byte, []byte) {
	t.Helper()
	stub := make([]byte, testPEOff)
	putU16(stub[0:2], testMZMagic)
	copy(stub[0x40:], "DOS stub message")
	putU32(stub[0x3C:0x40], testPEOff)

	peHdr := make([]byte, testPEHdrLen)
	putU16(peHdr[0:2], 0x014C)
	putU16(peHdr[2:4], clampU16(len(secData)))
	putU16(peHdr[16:18], testOptHdrSize)
	putU16(peHdr[20:22], 0x010B)
	putU32(peHdr[testSizeOfHdr:testSizeOfHdr+testWordSize], testHdrSize)

	secs, body, chunks := buildSections(t, secData)

	expected := make([]byte, testHdrSize+len(body))
	copy(expected, stub)
	putU32(expected[testPEOff:testPEOff+4], testPEMagic)
	copy(expected[testPEOff+4:], peHdr)
	copy(expected[testPEOff+4+len(peHdr):], secs)
	copy(expected[testHdrSize:], body)

	shr := buildSHR3(peHdr, secs, chunks)
	packed := make([]byte, testShrOff+len(shr))
	copy(packed, stub)
	putU32(packed[testPEOff:testPEOff+4], testPEMagic)
	putU16(packed[testPEOff+6:testPEOff+8], 1)
	putU16(packed[testPEOff+20:testPEOff+22], testOptHdrSize)
	secEnt := packed[testPEOff+24+testOptHdrSize:]
	copy(secEnt[0:8], ".shrink0")
	putU32(secEnt[16:20], clampU32(len(shr)))
	putU32(secEnt[20:24], testShrOff)
	copy(packed[testShrOff:], shr)
	return packed, expected
}

func TestDecompressSynthetic(t *testing.T) {
	sec0 := bytes.Repeat([]byte("CODE-SEGMENT-DATA-"), 128)
	sec1 := []byte{}
	sec2 := bytes.Repeat([]byte("RESOURCE-BYTES-"), 64)
	packed, expected := makeSyntheticPE(t, [][]byte{sec0, sec1, sec2})

	if !shrinker.IsEXE(packed) {
		t.Fatal("IsEXE returned false for valid synthetic Shrinker PE")
	}
	got, err := shrinker.Decompress(packed)
	if err != nil {
		t.Fatalf("Decompress failed: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("decompressed output mismatch: got %d bytes, want %d bytes", len(got), len(expected))
	}
}

func TestOpenAndRead(t *testing.T) {
	packed, expected := makeSyntheticPE(t, [][]byte{[]byte("hello shrinker world")})
	path := filepath.Join(t.TempDir(), "sample.exe")
	err := os.WriteFile(path, packed, 0o600)
	if err != nil {
		t.Fatalf("write temp file: %v", err)
	}

	got, err := shrinker.Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatal("Open output mismatch")
	}

	got, err = shrinker.Read(bytes.NewReader(packed))
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatal("Read output mismatch")
	}
}

func TestInvalidAndTruncated(t *testing.T) {
	if shrinker.IsEXE(nil) || shrinker.IsEXE([]byte("MZ")) {
		t.Fatal("IsEXE returned true for invalid input")
	}
	_, err := shrinker.Decompress([]byte("not an exe"))
	if !errors.Is(err, shrinker.ErrFormat) {
		t.Fatalf("expected ErrFormat, got %v", err)
	}

	packed, _ := makeSyntheticPE(t, [][]byte{bytes.Repeat([]byte("A"), 256)})
	_, err = shrinker.Decompress(packed[:len(packed)-10])
	if err == nil {
		t.Fatal("expected error for truncated compressed stream")
	}
	_, err = shrinker.Decompress(packed[:testShrOff+0x10])
	if !errors.Is(err, shrinker.ErrTruncated) {
		t.Fatalf("expected ErrTruncated for short SHR3 header, got %v", err)
	}
}
