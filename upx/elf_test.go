package upx_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/adler32"
	"io"
	"testing"

	"github.com/bengarrett/library/upx"
)

const (
	testELF32Format = 12
	testELF64Format = 22
	testELFVersion  = 14
	testELFMethod   = 2 // NRV2B/32
	testELFFilter32 = 0x46
	testELFFilter64 = 0x49
	testELFFilterID = 0x20
	testELFSumMod   = 251
)

type testBlockSpec struct {
	plain  []byte
	filter byte
	tag    byte
	raw    bool
}

func buildTestELF64Image() ([]byte, []byte, []byte, []byte) {
	// Original ELF64: 64-byte header + 2 PT_LOAD phdrs (56 each) = 176 bytes.
	const (
		hdrLen  = 64 + 2*56
		seg0End = hdrLen + 32
		seg1Off = seg0End + 16
		seg1Len = 24
		tailLen = 12
		total   = seg1Off + seg1Len + tailLen
	)
	raw := make([]byte, total)
	copy(raw[0:4], "\x7fELF")
	raw[4] = 2 // ELF64
	raw[5] = 1 // little-endian
	binary.LittleEndian.PutUint64(raw[24:32], 0x400000)
	binary.LittleEndian.PutUint64(raw[32:40], 64)
	binary.LittleEndian.PutUint16(raw[54:56], 56)
	binary.LittleEndian.PutUint16(raw[56:58], 2)

	writePhdr64(raw[64:], 1, 5, 0, 0x400000, seg0End, seg0End)
	writePhdr64(raw[120:], 1, 4, seg1Off, 0x401000, seg1Len, seg1Len)

	// Code block with CALL (E8), JMP (E9), and conditional JZ (0F 84).
	code := make([]byte, 32)
	code[0] = 0xE8
	binary.LittleEndian.PutUint32(code[1:5], 0x10)
	code[8] = 0xE9
	binary.LittleEndian.PutUint32(code[9:13], 0x20)
	code[16] = 0x0F
	code[17] = 0x84
	binary.LittleEndian.PutUint32(code[18:22], 0x30)
	copy(raw[hdrLen:seg0End], code)

	// Second PT_LOAD and gaps/tail.
	copy(raw[seg0End:seg1Off], "GAP0-ZERO-FILLED")
	copy(raw[seg1Off:seg1Off+seg1Len], "READONLY-SEGMENT-DATA-!!")
	copy(raw[seg1Off+seg1Len:], "SECTION-TAIL")

	// Filtered copy of code block for 0x49 (CALL + JMP + Jcc).
	filtered := bytes.Clone(code)
	applyTestFilter32(filtered, testELFFilterID, true)
	return raw, raw[:hdrLen], filtered, raw[seg1Off : seg1Off+seg1Len]
}

func buildTestELF32Image() ([]byte, []byte, []byte, []byte) {
	// Original ELF32: 52-byte header + 2 PT_LOAD phdrs (32 each) = 116 bytes.
	const (
		hdrLen  = 52 + 2*32
		seg0End = hdrLen + 32
		seg1Off = seg0End + 8
		seg1Len = 16
		total   = seg1Off + seg1Len
	)
	raw := make([]byte, total)
	copy(raw[0:4], "\x7fELF")
	raw[4] = 1 // ELF32
	raw[5] = 1 // little-endian
	binary.LittleEndian.PutUint32(raw[24:28], 0x08048000)
	binary.LittleEndian.PutUint32(raw[28:32], 52)
	binary.LittleEndian.PutUint16(raw[42:44], 32)
	binary.LittleEndian.PutUint16(raw[44:46], 2)

	writePhdr32(raw[52:], 1, 0, 0x08048000, seg0End, seg0End, 5)
	writePhdr32(raw[84:], 1, seg1Off, 0x08049000, seg1Len, seg1Len, 4)

	code := make([]byte, 32)
	code[0] = 0xE8
	binary.LittleEndian.PutUint32(code[1:5], 0x12)
	// Place a 0F 84 whose operand starts with the tag byte so we prove 0x46 leaves it alone.
	code[10] = 0x0F
	code[11] = 0x84
	code[12] = testELFFilterID
	code[13] = 0x01
	code[14] = 0x02
	code[15] = 0x03
	copy(raw[hdrLen:seg0End], code)
	copy(raw[seg0End:seg1Off], "GAP32!!!")
	copy(raw[seg1Off:], "DATA32-PAYLOAD!!")

	filtered := bytes.Clone(code)
	applyTestFilter32(filtered, testELFFilterID, false)
	return raw, raw[:hdrLen], filtered, raw[seg1Off:]
}

func applyTestFilter32(buf []byte, tag byte, conditional bool) {
	for i := 0; i+4 < len(buf); i++ {
		opPos := 0
		ok := false
		switch {
		case buf[i] == 0xE8 || buf[i] == 0xE9:
			opPos, ok = i+1, true
		case conditional && buf[i] == 0x0F && i+6 <= len(buf) && buf[i+1] >= 0x80 && buf[i+1] <= 0x8F:
			opPos, ok = i+2, true
		}
		if !ok || opPos+4 > len(buf) {
			continue
		}
		rel := binary.LittleEndian.Uint32(buf[opPos : opPos+4])
		abs := (rel + testU32(opPos)) & 0x00FFFFFF
		binary.BigEndian.PutUint32(buf[opPos:opPos+4], (uint32(tag)<<24)|abs)
		i = opPos + 3
	}
}

func writePhdr64(dst []byte, kind, flags uint32, off, va, filesz, memsz uint64) {
	binary.LittleEndian.PutUint32(dst[0:4], kind)
	binary.LittleEndian.PutUint32(dst[4:8], flags)
	binary.LittleEndian.PutUint64(dst[8:16], off)
	binary.LittleEndian.PutUint64(dst[16:24], va)
	binary.LittleEndian.PutUint64(dst[32:40], filesz)
	binary.LittleEndian.PutUint64(dst[40:48], memsz)
}

func writePhdr32(dst []byte, kind, off, va, filesz, memsz, flags uint32) {
	binary.LittleEndian.PutUint32(dst[0:4], kind)
	binary.LittleEndian.PutUint32(dst[4:8], off)
	binary.LittleEndian.PutUint32(dst[8:12], va)
	binary.LittleEndian.PutUint32(dst[16:20], filesz)
	binary.LittleEndian.PutUint32(dst[20:24], memsz)
	binary.LittleEndian.PutUint32(dst[24:28], flags)
}

func encodeTestBlock(buf *bytes.Buffer, spec testBlockSpec, packedHash, plainHash io.Writer) {
	var packed []byte
	method := byte(testELFMethod)
	if spec.raw {
		packed = spec.plain
		method = 0
	} else {
		packed = encodeNRV2BLiterals(spec.plain)
	}
	var hdr [12]byte
	binary.LittleEndian.PutUint32(hdr[0:4], testU32(len(spec.plain)))
	binary.LittleEndian.PutUint32(hdr[4:8], testU32(len(packed)))
	hdr[8] = method
	hdr[9] = spec.filter
	hdr[10] = spec.tag
	buf.Write(hdr[:])
	buf.Write(packed)
	_, _ = packedHash.Write(packed)
	_, _ = plainHash.Write(spec.plain)
}

func writeTestELFPackHeader(dst []byte, format byte, plainSum, packedSum uint32, fileSize int, filter, tag byte) {
	copy(dst[0:4], "UPX!")
	dst[4] = testELFVersion
	dst[5] = format
	dst[6] = testELFMethod
	dst[7] = 7
	binary.LittleEndian.PutUint32(dst[8:12], plainSum)
	binary.LittleEndian.PutUint32(dst[12:16], packedSum)
	binary.LittleEndian.PutUint32(dst[16:20], testU32(fileSize))
	binary.LittleEndian.PutUint32(dst[20:24], testU32(fileSize))
	binary.LittleEndian.PutUint32(dst[24:28], testU32(fileSize))
	dst[28] = filter
	dst[29] = tag
	var sum int
	for _, b := range dst[4:31] {
		sum += int(b)
	}
	dst[31] = byte(sum % testELFSumMod)
}

func packSyntheticELF(
	class, format byte, fileSize int, stream1, stream2 []testBlockSpec, plainRaw []byte, filter, tag byte,
) []byte {
	hdrSize := 64 + 56
	if class == 1 {
		hdrSize = 52 + 32
	}
	overlayOff := hdrSize + 12
	var out bytes.Buffer
	out.Write(make([]byte, hdrSize))
	writeELFMetaHeaders(&out, format, fileSize)

	packedHash := adler32.New()
	plainHash := adler32.New()
	stream1Start := overlayOff + 12
	for _, spec := range stream1 {
		encodeTestBlock(&out, spec, packedHash, plainHash)
	}
	for out.Len()%4 != 0 {
		out.WriteByte(0)
	}
	// Stub pointer pair + tiny placeholder stub.
	var ptrs [8]byte
	binary.LittleEndian.PutUint32(ptrs[0:4], testU32(stream1Start))
	binary.LittleEndian.PutUint32(ptrs[4:8], testU32(out.Len()+4))
	out.Write(ptrs[:])
	entryOff := out.Len()
	out.Write([]byte{0xC3, 0x90, 0x90, 0x90})
	execEnd := out.Len()

	for out.Len()%4 != 0 {
		out.WriteByte(0)
	}
	for _, spec := range stream2 {
		encodeTestBlock(&out, spec, packedHash, plainHash)
	}
	// EOF sentinel.
	var eof [12]byte
	copy(eof[4:8], "UPX!")
	out.Write(eof[:])

	var packHdr [32]byte
	writeTestELFPackHeader(packHdr[:], format, adler32.Checksum(plainRaw), packedHash.Sum32(), fileSize, filter, tag)
	out.Write(packHdr[:])

	var trailer [4]byte
	binary.LittleEndian.PutUint32(trailer[:], testU32(overlayOff))
	out.Write(trailer[:])

	buf := out.Bytes()
	writePackedELFHeaders(buf, class, entryOff, execEnd)
	return buf
}

func writeELFMetaHeaders(out *bytes.Buffer, format byte, fileSize int) {
	var linfo [12]byte
	copy(linfo[4:8], "UPX!")
	linfo[10] = testELFVersion
	linfo[11] = format
	out.Write(linfo[:])

	var pinfo [12]byte
	binary.LittleEndian.PutUint32(pinfo[4:8], testU32(fileSize))
	binary.LittleEndian.PutUint32(pinfo[8:12], testU32(fileSize))
	out.Write(pinfo[:])
}

func writePackedELFHeaders(buf []byte, class byte, entryOff, execEnd int) {
	copy(buf[0:4], "\x7fELF")
	buf[4] = class
	buf[5] = 1
	if class == 2 {
		binary.LittleEndian.PutUint64(buf[24:32], uint64(0x400000)+uint64(testU32(entryOff)))
		binary.LittleEndian.PutUint64(buf[32:40], 64)
		binary.LittleEndian.PutUint16(buf[54:56], 56)
		binary.LittleEndian.PutUint16(buf[56:58], 1)
		execSize := uint64(testU32(execEnd))
		writePhdr64(buf[64:], 1, 5, 0, 0x400000, execSize, execSize)
		return
	}
	binary.LittleEndian.PutUint32(buf[24:28], testU32(0x08048000+entryOff))
	binary.LittleEndian.PutUint32(buf[28:32], 52)
	binary.LittleEndian.PutUint16(buf[42:44], 32)
	binary.LittleEndian.PutUint16(buf[44:46], 1)
	writePhdr32(buf[52:], 1, 0, 0x08048000, testU32(execEnd), testU32(execEnd), 5)
}

func TestDecompressSyntheticELF64(t *testing.T) {
	raw, hdr, filteredCode, seg1 := buildTestELF64Image()
	plainOrder := bytes.Join([][]byte{
		hdr,
		raw[len(hdr) : len(hdr)+len(filteredCode)],
		seg1,
		raw[len(hdr)+len(filteredCode) : len(raw)-len(seg1)-12],
		raw[len(raw)-12:],
	}, nil)
	stream1 := []testBlockSpec{
		{plain: hdr, filter: 0, tag: 0, raw: true},
		{plain: filteredCode, filter: testELFFilter64, tag: testELFFilterID, raw: false},
		{plain: seg1, filter: 0, tag: 0, raw: false},
	}
	stream2 := []testBlockSpec{
		{plain: raw[len(hdr)+len(filteredCode) : len(raw)-len(seg1)-12], filter: 0, tag: 0, raw: false},
		{plain: raw[len(raw)-12:], filter: 0, tag: 0, raw: true},
	}
	packed := packSyntheticELF(
		2, testELF64Format, len(raw), stream1, stream2, plainOrder, testELFFilter64, testELFFilterID,
	)
	if !upx.IsEXE(packed) {
		t.Fatal("IsEXE returned false for synthetic ELF64")
	}
	got, err := upx.Decompress(packed)
	if err != nil {
		t.Fatalf("Decompress ELF64 failed: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("ELF64 output mismatch:\ngot:  %x\nwant: %x", got, raw)
	}
}

func TestDecompressSyntheticELF32(t *testing.T) {
	raw, hdr, filteredCode, seg1 := buildTestELF32Image()
	gapStart := len(hdr) + len(filteredCode)
	gapEnd := len(raw) - len(seg1)
	plainOrder := bytes.Join([][]byte{
		hdr,
		raw[len(hdr):gapStart],
		seg1,
		raw[gapStart:gapEnd],
	}, nil)
	stream1 := []testBlockSpec{
		{plain: hdr, filter: 0, tag: 0, raw: false},
		{plain: filteredCode, filter: testELFFilter32, tag: testELFFilterID, raw: false},
		{plain: seg1, filter: 0, tag: 0, raw: false},
	}
	stream2 := []testBlockSpec{
		{plain: raw[gapStart:gapEnd], filter: 0, tag: 0, raw: true},
	}
	packed := packSyntheticELF(
		1, testELF32Format, len(raw), stream1, stream2, plainOrder, testELFFilter32, testELFFilterID,
	)
	if !upx.IsEXE(packed) {
		t.Fatal("IsEXE returned false for synthetic ELF32")
	}
	got, err := upx.Decompress(packed)
	if err != nil {
		t.Fatalf("Decompress ELF32 failed: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("ELF32 output mismatch:\ngot:  %x\nwant: %x", got, raw)
	}
}

func TestELFErrors(t *testing.T) {
	raw, hdr, filteredCode, seg1 := buildTestELF64Image()
	plainOrder := bytes.Join([][]byte{
		hdr,
		raw[len(hdr) : len(hdr)+len(filteredCode)],
		seg1,
		raw[len(hdr)+len(filteredCode) : len(raw)-len(seg1)-12],
		raw[len(raw)-12:],
	}, nil)
	stream1 := []testBlockSpec{
		{plain: hdr, filter: 0, tag: 0, raw: true},
		{plain: filteredCode, filter: testELFFilter64, tag: testELFFilterID, raw: false},
		{plain: seg1, filter: 0, tag: 0, raw: false},
	}
	stream2 := []testBlockSpec{
		{plain: raw[len(hdr)+len(filteredCode) : len(raw)-len(seg1)-12], filter: 0, tag: 0, raw: false},
		{plain: raw[len(raw)-12:], filter: 0, tag: 0, raw: true},
	}
	packed := packSyntheticELF(
		2, testELF64Format, len(raw), stream1, stream2, plainOrder, testELFFilter64, testELFFilterID,
	)

	// Non-UPX ELF is rejected.
	if upx.IsEXE(raw) {
		t.Fatal("IsEXE returned true for unpacked ELF64")
	}

	// Corrupted payload triggers checksum error.
	corrupt := bytes.Clone(packed)
	corrupt[160] ^= 0xFF
	_, err := upx.Decompress(corrupt)
	if !errors.Is(err, upx.ErrFormat) {
		t.Fatalf("expected ErrFormat for bad ELF checksum, got %v", err)
	}

	// Big-endian ELF is rejected as unsupported.
	bigEnd := bytes.Clone(packed)
	bigEnd[5] = 2
	_, err = upx.Decompress(bigEnd)
	if !errors.Is(err, upx.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported for big-endian ELF, got %v", err)
	}

	// Truncated ELF returns ErrFormat (missing trailing header).
	_, err = upx.Decompress(packed[:len(packed)-10])
	if !errors.Is(err, upx.ErrFormat) {
		t.Fatalf("expected ErrFormat for truncated ELF trailer, got %v", err)
	}
}
