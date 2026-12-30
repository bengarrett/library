package upx_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/adler32"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/bengarrett/library/upx"
)

const (
	testPEOff      = 0x40
	testPEOptSize  = 0xE0
	testPESecSize  = 40
	testPEHdrSize  = 0x400
	testPEBaseVA   = 0x1000
	testPEImgBase  = 0x400000
	testPEFormat   = 9
	testPEVersion  = 13
	testPEMethod   = 2 // NRV2B/32
	testPEFilter   = 0x26
	testPEFilterID = 0x05
	testPESumMod   = 251
)

// encodeNRV2BLiterals encodes a small buffer as literal-only NRV2B/32 bytes
// followed by the end-of-stream marker.
func encodeNRV2BLiterals(src []byte) []byte {
	var data []byte
	wordPos := -1
	var bits uint32
	used := 32

	flush := func() {
		if wordPos >= 0 {
			padded := bits << (32 - used)
			binary.LittleEndian.PutUint32(data[wordPos:wordPos+4], padded)
		}
	}
	putBit := func(v uint32) {
		if used == 32 {
			flush()
			wordPos = len(data)
			data = append(data, 0, 0, 0, 0)
			bits = 0
			used = 0
		}
		bits = (bits << 1) | (v & 1)
		used++
	}
	for _, b := range src {
		putBit(1)
		data = append(data, b)
	}
	putBit(0)
	// Standard varint for 0x01000002 (minus bias 3 -> 0xFFFFFF).
	var codeBits []uint32
	for v := uint32(0x01000002); v > 1; v >>= 1 {
		codeBits = append(codeBits, v&1)
	}
	for i, bit := range slices.Backward(codeBits) {
		putBit(bit)
		if i == 0 {
			putBit(1)
		} else {
			putBit(0)
		}
	}
	data = append(data, 0xFF)
	flush()
	return data
}

func writePESection(dst []byte, name string, vSize, va, rawSize, rawPtr uint32) {
	copy(dst[:8], name)
	binary.LittleEndian.PutUint32(dst[8:12], vSize)
	binary.LittleEndian.PutUint32(dst[12:16], va)
	binary.LittleEndian.PutUint32(dst[16:20], rawSize)
	binary.LittleEndian.PutUint32(dst[20:24], rawPtr)
}

func buildPEHeader(secCount uint16, impRVA, expRVA, expSize, relocRVA uint32) []byte {
	hdr := make([]byte, 24+testPEOptSize+int(secCount)*testPESecSize)
	binary.LittleEndian.PutUint32(hdr[0:4], 0x4550)
	binary.LittleEndian.PutUint16(hdr[4:6], 0x014C)
	binary.LittleEndian.PutUint16(hdr[6:8], secCount)
	binary.LittleEndian.PutUint16(hdr[20:22], testPEOptSize)
	opt := hdr[24:]
	binary.LittleEndian.PutUint16(opt[0:2], 0x010B)
	binary.LittleEndian.PutUint32(opt[28:32], testPEImgBase)
	binary.LittleEndian.PutUint32(opt[60:64], testPEHdrSize)
	binary.LittleEndian.PutUint32(opt[92:96], 16)
	binary.LittleEndian.PutUint32(opt[96:100], expRVA)
	binary.LittleEndian.PutUint32(opt[100:104], expSize)
	binary.LittleEndian.PutUint32(opt[104:108], impRVA)
	binary.LittleEndian.PutUint32(opt[136:140], relocRVA)
	return hdr
}

func makeSyntheticPEPlain() []byte {
	const (
		codeRaw  = 0x400
		idataRaw = 0x600
		relocRaw = 0x800
		secLen   = 0x200
		impOff   = 0x600
		relOff   = 0x640
		hdrOff   = 0x650
		plainLen = 0x880
	)
	plain := make([]byte, plainLen)
	origCallTarget := uint32(0x00000020)
	filtered := ((uint32(testPEFilterID) << 24) | (origCallTarget + 1)) & 0xFFFFFFFF
	plain[0] = 0xE8
	binary.BigEndian.PutUint32(plain[1:5], filtered)
	origRelocVal := uint32(testPEImgBase + testPEBaseVA + 0x40)
	swapped := origRelocVal - (testPEImgBase + testPEBaseVA)
	binary.BigEndian.PutUint32(plain[0x10:0x14], swapped)

	binary.LittleEndian.PutUint32(plain[0x200+12:0x200+16], 0x1240)
	binary.LittleEndian.PutUint32(plain[0x260:0x264], 0x1280)
	binary.LittleEndian.PutUint32(plain[impOff:impOff+4], 0x10)
	binary.LittleEndian.PutUint32(plain[impOff+4:impOff+8], 0x260)
	pos := impOff + 8
	plain[pos] = 1
	pos++
	pos += copy(plain[pos:], "Beep\x00")
	plain[pos] = 0

	plain[relOff] = 0x14
	plain[relOff+1] = 0

	origHdr := buildPEHeader(3, 0x1200, 0, 0, 0x1400)
	secTbl := origHdr[24+testPEOptSize:]
	writePESection(secTbl[0:], "CODE", secLen, 0x1000, secLen, codeRaw)
	writePESection(secTbl[40:], ".idata", secLen, 0x1200, secLen, idataRaw)
	writePESection(secTbl[80:], ".reloc", secLen, 0x1400, secLen, relocRaw)
	copy(plain[hdrOff:], origHdr)
	metaPos := hdrOff + len(origHdr)
	binary.LittleEndian.PutUint32(plain[metaPos:metaPos+4], impOff)
	binary.LittleEndian.PutUint32(plain[metaPos+8:metaPos+12], relOff)
	binary.LittleEndian.PutUint32(plain[len(plain)-4:], hdrOff)
	return plain
}

func makeSyntheticUPXPE(t *testing.T, overlay []byte) ([]byte, []byte) {
	t.Helper()
	plain := makeSyntheticPEPlain()
	packedStream := encodeNRV2BLiterals(plain)
	upx2Raw := testPEHdrSize + ((len(packedStream) + 0x200 + 0x1FF) &^ 0x1FF)
	upx2 := make([]byte, 0x200)
	copy(upx2[0x10:], "KERNEL32.DLL\x00")
	out := make([]byte, upx2Raw+len(upx2)+len(overlay))
	binary.LittleEndian.PutUint16(out[0:2], 0x5A4D)
	binary.LittleEndian.PutUint32(out[0x3C:0x40], testPEOff)
	pHdr := buildPEHeader(3, 0x3000, 0, 0, 0)
	pSec := pHdr[24+testPEOptSize:]
	writePESection(pSec[0:], "UPX0", 0x1000, testPEBaseVA, 0, testPEHdrSize)
	writePESection(pSec[40:], "UPX1", 0x1000, 0x2000, testU32(upx2Raw-testPEHdrSize), testPEHdrSize)
	writePESection(pSec[80:], "UPX2", 0x1000, 0x3000, testU32(len(upx2)), testU32(upx2Raw))
	copy(out[testPEOff:], pHdr)
	writePackHeader(out[testPEHdrSize-32:testPEHdrSize], plain, packedStream)
	copy(out[testPEHdrSize:], packedStream)
	copy(out[upx2Raw:], upx2)
	copy(out[upx2Raw+len(upx2):], overlay)
	return out, overlay
}

func writePackHeader(dst, plain, packed []byte) {
	copy(dst[0:4], "UPX!")
	dst[4] = testPEVersion
	dst[5] = testPEFormat
	dst[6] = testPEMethod
	dst[7] = 8
	binary.LittleEndian.PutUint32(dst[8:12], adler32.Checksum(plain))
	binary.LittleEndian.PutUint32(dst[12:16], adler32.Checksum(packed))
	binary.LittleEndian.PutUint32(dst[16:20], testU32(len(plain)))
	binary.LittleEndian.PutUint32(dst[20:24], testU32(len(packed)))
	binary.LittleEndian.PutUint32(dst[24:28], 0xA00)
	dst[28] = testPEFilter
	dst[29] = testPEFilterID
	var sum int
	for _, b := range dst[4:31] {
		sum += int(b)
	}
	dst[31] = byte(sum % testPESumMod)
}

func testU32(value int) uint32 {
	if value < 0 {
		return 0
	}
	if value > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(value)
}

func TestDecompressSyntheticWin32PE(t *testing.T) {
	overlay := []byte("PE-OVERLAY-TAIL")
	packed, wantOverlay := makeSyntheticUPXPE(t, overlay)
	if !upx.IsEXE(packed) {
		t.Fatal("IsEXE returned false for synthetic Win32 PE")
	}
	got, err := upx.Decompress(packed)
	if err != nil {
		t.Fatalf("Decompress failed: %v", err)
	}
	// Verify unfiltered CALL target at CODE raw offset 0x400.
	callTarget := binary.LittleEndian.Uint32(got[0x401:0x405])
	if got[0x400] != 0xE8 || callTarget != 0x20 {
		t.Fatalf("unexpected CALL target: op=%#x target=%#x", got[0x400], callTarget)
	}
	// Verify restored relocation value at CODE raw offset 0x410.
	relocVal := binary.LittleEndian.Uint32(got[0x410:0x414])
	wantVal := uint32(testPEImgBase + testPEBaseVA + 0x40)
	if relocVal != wantVal {
		t.Fatalf("unexpected relocated value: got %#x, want %#x", relocVal, wantVal)
	}
	// Verify restored import DLL name and function name.
	if !bytes.HasPrefix(got[0x640:], []byte("KERNEL32.DLL\x00")) {
		t.Fatalf("missing DLL name in .idata: %q", got[0x640:0x650])
	}
	if !bytes.HasPrefix(got[0x682:], []byte("Beep\x00")) {
		t.Fatalf("missing import function name in .idata: %q", got[0x682:0x68A])
	}
	// Verify overlay preserved.
	if !bytes.HasSuffix(got, wantOverlay) {
		t.Fatal("trailing overlay not preserved")
	}
}

func TestWin32PEErrors(t *testing.T) {
	packed, _ := makeSyntheticUPXPE(t, nil)
	corrupt := bytes.Clone(packed)
	corrupt[testPEHdrSize+4] ^= 0xFF
	_, err := upx.Decompress(corrupt)
	if !errors.Is(err, upx.ErrFormat) {
		t.Fatalf("expected ErrFormat for bad PE checksum, got %v", err)
	}
	_, err = upx.Decompress(packed[:testPEHdrSize+8])
	if !errors.Is(err, upx.ErrTruncated) {
		t.Fatalf("expected ErrTruncated for short UPX1, got %v", err)
	}
}

func TestWin32PEObsoleteVersionError(t *testing.T) {
	plain := make([]byte, 0x100)
	binary.LittleEndian.PutUint32(plain[len(plain)-4:], 0x40) // relative tail offset, no PE\0\0 header
	packedStream := encodeNRV2BLiterals(plain)
	upx1Size := ((len(packedStream) + 0x200 + 0x1FF) &^ 0x1FF)
	buf := make([]byte, testPEHdrSize+upx1Size)
	binary.LittleEndian.PutUint16(buf[0:2], 0x5A4D)
	binary.LittleEndian.PutUint32(buf[0x3C:0x40], testPEOff)
	hdr := buildPEHeader(2, 0, 0, 0, 0)
	sec := hdr[24+testPEOptSize:]
	writePESection(sec[0:], "UPX0", 0x1000, testPEBaseVA, 0, testPEHdrSize)
	writePESection(sec[40:], "UPX1", 0x1000, 0x2000, testU32(upx1Size), testPEHdrSize)
	copy(buf[testPEOff:], hdr)
	packHdr := buf[testPEHdrSize-32 : testPEHdrSize]
	writePackHeader(packHdr, plain, packedStream)
	packHdr[4] = 10 // UPX 1.0x
	var sum int
	for _, b := range packHdr[4:31] {
		sum += int(b)
	}
	packHdr[31] = byte(sum % testPESumMod)
	copy(buf[testPEHdrSize:], packedStream)

	_, err := upx.Decompress(buf)
	if !errors.Is(err, upx.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported for ver=10 PE, got %v", err)
	}
	if !strings.Contains(err.Error(), "early releases for win32") {
		t.Fatalf("expected early release reason in error, got %q", err.Error())
	}
}
