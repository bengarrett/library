// Package shrinker decompresses Win32 PE executables packed with Blink Inc.
// Shrinker v3.2-3.3.
//
// Format reference:
//   - [Archive Team]
//   - Unshrinker 1.0 (SHRUNP.EXE) by Andrew Shipinsky (1998), analyzed for the
//     SHR3 header layout, CBC-XOR table decoding, chunk table, and PE
//     reconstruction details
//
// [Archive Team]: https://fileformats.archiveteam.org/wiki/Shrinker
package shrinker

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

var (
	ErrFormat    = errors.New("shrinker: invalid executable")
	ErrTruncated = errors.New("shrinker: truncated data")
)

const (
	mzMagic       = 0x5A4D // "MZ"
	peMagic       = 0x4550 // "PE\x00\x00" (low 16 bits)
	peSigLen      = 4
	peOffField    = 0x3C
	minDOSHeader  = 0x40
	coffHeaderLen = 20
	optHeaderOff  = 24 // relative to PE signature
	nsecOff       = 6  // NumberOfSections in PE header
	optSizeOff    = 20 // SizeOfOptionalHeader in PE header
	secEntLen     = 40
	secRawSizeOff = 16
	secRawPtrOff  = 20

	shrMagic     = "SHR3"
	shrMagicLen  = 4
	shrPEOff     = 0x20  // original COFF + optional header start inside SHR3 block
	shrPEHdrLen  = 0xF4  // 20-byte COFF + 224-byte PE32 optional header
	shrSecTblOff = 0x114 // shrPEOff + shrPEHdrLen
	shrKey       = 0x43534A4A
	wordSize     = 4
	tblHdrLen    = 2 * wordSize
	defHdrSize   = 0x400
	maxSections  = 96
	maxChunks    = 65536
	maxOutput    = 64 << 20
	sizeOfHdrOff = 60 // SizeOfHeaders inside PE32 optional header
)

// IsEXE reports whether data appears to be a Shrinker v3.2-3.3 packed Win32 PE.
func IsEXE(data []byte) bool {
	_, ok := findSHR3(data)
	return ok
}

// Open reads and decompresses the named Shrinker executable.
func Open(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("shrinker: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()
	return Read(f)
}

// Read reads and decompresses a Shrinker executable from r.
func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("shrinker: %w", err)
	}
	return Decompress(data)
}

// Decompress unpacks a Shrinker v3.2-3.3 Win32 PE executable back into a
// standard PE executable while preserving the original DOS stub.
func Decompress(data []byte) ([]byte, error) {
	peOff, ok := findPE(data)
	if !ok {
		return nil, ErrFormat
	}
	shrOff, ok := findSHR3(data)
	if !ok {
		return nil, ErrFormat
	}
	if shrOff+shrSecTblOff > len(data) {
		return nil, ErrTruncated
	}
	peHdr := data[shrOff+shrPEOff : shrOff+shrSecTblOff]
	nsec := int(binary.LittleEndian.Uint16(peHdr[2:4]))
	if nsec <= 0 || nsec > maxSections {
		return nil, ErrFormat
	}
	secTblEnd := shrOff + shrSecTblOff + nsec*secEntLen
	if secTblEnd > len(data) {
		return nil, ErrTruncated
	}
	secs := decodeCBC(data[shrOff+shrSecTblOff:secTblEnd], nsec*secEntLen/wordSize)
	body, err := unpackChunks(data, secTblEnd)
	if err != nil {
		return nil, err
	}
	return build(data[:peOff], peHdr, secs, nsec, body)
}

func findPE(data []byte) (int, bool) {
	if len(data) < minDOSHeader {
		return 0, false
	}
	if binary.LittleEndian.Uint16(data[0:2]) != mzMagic {
		return 0, false
	}
	off := int(binary.LittleEndian.Uint32(data[peOffField : peOffField+wordSize]))
	if off < minDOSHeader || off+optHeaderOff > len(data) {
		return 0, false
	}
	if binary.LittleEndian.Uint32(data[off:off+peSigLen]) != peMagic {
		return 0, false
	}
	return off, true
}

func findSHR3(data []byte) (int, bool) {
	peOff, ok := findPE(data)
	if !ok {
		return 0, false
	}
	nsec := int(binary.LittleEndian.Uint16(data[peOff+nsecOff : peOff+nsecOff+2]))
	optSize := int(binary.LittleEndian.Uint16(data[peOff+optSizeOff : peOff+optSizeOff+2]))
	if nsec <= 0 || nsec > maxSections {
		return 0, false
	}
	secBase := peOff + optHeaderOff + optSize
	if secBase+nsec*secEntLen > len(data) {
		return 0, false
	}
	for i := range nsec {
		entry := data[secBase+i*secEntLen:]
		rawSize := int(binary.LittleEndian.Uint32(entry[secRawSizeOff : secRawSizeOff+wordSize]))
		rawPtr := int(binary.LittleEndian.Uint32(entry[secRawPtrOff : secRawPtrOff+wordSize]))
		if rawSize < shrMagicLen || rawPtr < 0 || rawPtr+shrMagicLen > len(data) {
			continue
		}
		if string(data[rawPtr:rawPtr+shrMagicLen]) == shrMagic {
			return rawPtr, true
		}
	}
	return 0, false
}

// decodeCBC decrypts n little-endian 32-bit words using Shrinker's CBC-XOR key.
func decodeCBC(src []byte, n int) []byte {
	out := make([]byte, n*wordSize)
	key := uint32(shrKey)
	for i := range n {
		pos := i * wordSize
		enc := binary.LittleEndian.Uint32(src[pos : pos+wordSize])
		binary.LittleEndian.PutUint32(out[pos:pos+wordSize], enc^key)
		key = enc
	}
	return out
}

func unpackChunks(data []byte, tblOff int) ([]byte, error) {
	if tblOff+tblHdrLen > len(data) {
		return nil, ErrTruncated
	}
	count := int(binary.LittleEndian.Uint32(data[tblOff : tblOff+wordSize]))
	if count < 2 || count > maxChunks {
		return nil, ErrFormat
	}
	offsStart := tblOff + tblHdrLen
	streamBase := offsStart + count*wordSize
	if streamBase > len(data) {
		return nil, ErrTruncated
	}
	offsRaw := decodeCBC(data[offsStart:streamBase], count)
	offs := make([]int, count)
	for i := range count {
		offs[i] = int(binary.LittleEndian.Uint32(offsRaw[i*wordSize : (i+1)*wordSize]))
	}
	offs[0] = 0
	return inflateAll(data, streamBase, offs)
}

func inflateAll(data []byte, base int, offs []int) ([]byte, error) {
	var out []byte
	for i := range len(offs) - 1 {
		endOff := offs[i+1]
		if endOff == 0 {
			break
		}
		start := base + offs[i]
		end := base + endOff
		if start < base || end < start || end > len(data) {
			return nil, ErrTruncated
		}
		chunk, err := inflateChunk(data[start:end], maxOutput-len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
	}
	return out, nil
}

func inflateChunk(src []byte, limit int) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(src))
	defer func() {
		_ = r.Close()
	}()
	limited := io.LimitReader(r, int64(limit)+1)
	chunk, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("shrinker: inflate: %w", err)
	}
	if len(chunk) > limit {
		return nil, ErrFormat
	}
	return chunk, nil
}

func build(stub, peHdr, secs []byte, nsec int, body []byte) ([]byte, error) {
	hdrEnd := len(stub) + peSigLen + len(peHdr) + len(secs)
	if hdrEnd > maxOutput {
		return nil, ErrFormat
	}
	hdrSize := defHdrSize
	if len(peHdr) >= coffHeaderLen+sizeOfHdrOff+wordSize {
		val := int(binary.LittleEndian.Uint32(peHdr[coffHeaderLen+sizeOfHdrOff : coffHeaderLen+sizeOfHdrOff+wordSize]))
		if val >= hdrEnd && val <= maxOutput {
			hdrSize = val
		}
	}
	if hdrSize < hdrEnd {
		hdrSize = hdrEnd
	}
	if hdrSize+len(body) > maxOutput {
		return nil, ErrFormat
	}

	rawPtr := hdrSize
	for i := range nsec {
		entry := secs[i*secEntLen:]
		binary.LittleEndian.PutUint32(entry[secRawPtrOff:secRawPtrOff+wordSize], uint32(rawPtr))
		rawSize := int(binary.LittleEndian.Uint32(entry[secRawSizeOff : secRawSizeOff+wordSize]))
		rawPtr += rawSize
	}

	out := make([]byte, hdrSize+len(body))
	copy(out, stub)
	pos := len(stub)
	if pos < 0 || pos > math.MaxUint32 {
		return nil, ErrFormat
	}
	binary.LittleEndian.PutUint32(out[peOffField:peOffField+wordSize], uint32(pos))
	binary.LittleEndian.PutUint32(out[pos:pos+peSigLen], peMagic)
	pos += peSigLen
	pos += copy(out[pos:], peHdr)
	copy(out[pos:], secs)
	copy(out[hdrSize:], body)
	return out, nil
}
