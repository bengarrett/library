package exepack_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/bengarrett/library/exepack"
)

func TestIsEXEAndDecompress(t *testing.T) {
	t.Parallel()

	if exepack.IsEXE([]byte("not an exe")) {
		t.Fatal("IsEXE(invalid) = true, want false")
	}

	// Uncompressed prefix (8 bytes) + RLE fill of 8 bytes of 0x41 ('A').
	var code bytes.Buffer
	code.Write([]byte{0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90})
	// Fill command: fillByte, count (LE16), cmd (0xB0 | 0x01).
	code.WriteByte(0x41)
	_ = binary.Write(&code, binary.LittleEndian, uint16(8))
	code.WriteByte(0xB1)
	// Trailing padding bytes.
	code.Write([]byte{0xFF, 0xFF})

	// Build EXEPACK header (16 bytes) + stub marker + 16 empty reloc buckets (32 bytes).
	var stub bytes.Buffer
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint16(hdr[0:2], 0x0010) // real IP
	binary.LittleEndian.PutUint16(hdr[2:4], 0x0000) // real CS
	binary.LittleEndian.PutUint16(hdr[6:8], 16+22+32)
	binary.LittleEndian.PutUint16(hdr[8:10], 0x0100)  // real SP
	binary.LittleEndian.PutUint16(hdr[10:12], 0x0001) // real SS
	binary.LittleEndian.PutUint16(hdr[12:14], 1)      // destLen = 1 paragraph (16 bytes)
	copy(hdr[14:16], "RB")
	stub.Write(hdr)
	stub.WriteString("Packed file is corrupt")
	stub.Write(make([]byte, 32))

	// Pad code so ep_hdr is paragraph-aligned after 32-byte MZ header.
	codeBytes := code.Bytes()
	for len(codeBytes)%16 != 0 {
		codeBytes = append(codeBytes, 0xFF)
	}
	cs := uint16(len(codeBytes) / 16)
	mz := make([]byte, 32)
	copy(mz[0:2], "MZ")
	binary.LittleEndian.PutUint16(mz[8:10], 2)   // 32-byte header
	binary.LittleEndian.PutUint16(mz[20:22], 16) // IP = 16
	binary.LittleEndian.PutUint16(mz[22:24], cs) // CS

	exe := make([]byte, 0, len(mz)+len(codeBytes)+stub.Len())
	exe = append(exe, mz...)
	exe = append(exe, codeBytes...)
	exe = append(exe, stub.Bytes()...)

	if !exepack.IsEXE(exe) {
		t.Fatal("IsEXE(synthetic) = false, want true")
	}
	got, err := exepack.Decompress(exe)
	if err != nil {
		t.Fatalf("Decompress error: %v", err)
	}
	wantPayload := append(bytes.Repeat([]byte{0x90}, 8), bytes.Repeat([]byte{0x41}, 8)...)
	if !bytes.Equal(got[32:], wantPayload) {
		t.Fatalf("payload = %x, want %x", got[32:], wantPayload)
	}
	if binary.LittleEndian.Uint16(got[20:22]) != 0x0010 {
		t.Fatalf("realIP = %#x, want 0x10", binary.LittleEndian.Uint16(got[20:22]))
	}
}
