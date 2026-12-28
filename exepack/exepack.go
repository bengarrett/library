// Package exepack decompresses DOS executables packed with Microsoft EXEPACK.
package exepack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
)

var (
	ErrInvalid     = errors.New("exepack: invalid executable")
	ErrUnsupported = errors.New("exepack: unsupported variant")
	ErrCorrupt     = errors.New("exepack: corrupt compressed data")
)

const (
	mzMinSize    = 28
	mzPageSize   = 512
	mzParaSize   = 16
	mzMinHdrSize = 32
	hdrLenShort  = 16
	hdrLenLong   = 18
	sigRB        = "RB"
	relocBuckets = 16
	maxUnpacked  = 1 << 20
	opFill       = 0xB0
	opCopy       = 0xB2
	opMask       = 0xFE
	opFinal      = 0x01
	padByte      = 0xFF
)

type header struct {
	lastPage uint16
	pages    uint16
	paras    uint16
	minAlloc uint16
	maxAlloc uint16
	ss       uint16
	sp       uint16
	ip       uint16
	cs       uint16
}

type info struct {
	realIP   uint16
	realCS   uint16
	memStart uint16
	size     uint16
	realSP   uint16
	realSS   uint16
	destLen  uint16
	skipLen  uint16
	start    int
	hdrLen   int
	codePos  int
	codeLen  int
}

type reloc struct {
	offset  uint16
	segment uint16
}

// IsEXE reports whether data starts with a Microsoft EXEPACK executable.
func IsEXE(data []byte) bool {
	_, err := parseInfo(data)
	return err == nil
}

// Decompress unpacks a Microsoft EXEPACK executable and returns a standard
// DOS MZ executable.
func Decompress(data []byte) ([]byte, error) {
	in, err := parseInfo(data)
	if err != nil {
		return nil, err
	}
	mz := readHeader(data)
	if in.codePos < 0 || in.codePos > in.start || in.start+int(in.size) > len(data) {
		return nil, ErrCorrupt
	}
	destSize := int(in.destLen) * mzParaSize
	if destSize <= 0 || destSize > maxUnpacked {
		return nil, ErrUnsupported
	}
	stub := data[in.start : in.start+int(in.size)]
	relocOff, ok := findRelocs(stub, in.hdrLen)
	if !ok {
		return nil, ErrUnsupported
	}
	code, err := unpack(data[in.codePos:in.start], destSize)
	if err != nil {
		return nil, err
	}
	relocs, err := parseRelocs(stub[relocOff:])
	if err != nil {
		return nil, err
	}
	return buildEXE(mz, in, code, relocs), nil
}

func readHeader(data []byte) header {
	return header{
		lastPage: binary.LittleEndian.Uint16(data[2:4]),
		pages:    binary.LittleEndian.Uint16(data[4:6]),
		paras:    binary.LittleEndian.Uint16(data[8:10]),
		minAlloc: binary.LittleEndian.Uint16(data[10:12]),
		maxAlloc: binary.LittleEndian.Uint16(data[12:14]),
		ss:       binary.LittleEndian.Uint16(data[14:16]),
		sp:       binary.LittleEndian.Uint16(data[16:18]),
		ip:       binary.LittleEndian.Uint16(data[20:22]),
		cs:       binary.LittleEndian.Uint16(data[22:24]),
	}
}

func parseInfo(data []byte) (info, error) {
	var empty info
	if len(data) < mzMinSize || data[0] != 'M' || data[1] != 'Z' {
		return empty, ErrInvalid
	}
	mz := readHeader(data)
	if mz.ip != hdrLenShort && mz.ip != hdrLenLong {
		return empty, ErrUnsupported
	}
	cs := int(mz.cs)
	if cs > math.MaxInt16 {
		cs -= math.MaxUint16 + 1
	}
	codePos := int(mz.paras) * mzParaSize
	start := codePos + cs*mzParaSize
	hdrLen := int(mz.ip)
	if start < codePos || start+hdrLen > len(data) {
		return empty, ErrInvalid
	}
	raw := data[start : start+hdrLen]
	if string(raw[hdrLen-2:hdrLen]) != sigRB {
		return empty, ErrUnsupported
	}
	in := info{
		realIP:   binary.LittleEndian.Uint16(raw[0:2]),
		realCS:   binary.LittleEndian.Uint16(raw[2:4]),
		memStart: binary.LittleEndian.Uint16(raw[4:6]),
		size:     binary.LittleEndian.Uint16(raw[6:8]),
		realSP:   binary.LittleEndian.Uint16(raw[8:10]),
		realSS:   binary.LittleEndian.Uint16(raw[10:12]),
		destLen:  binary.LittleEndian.Uint16(raw[12:14]),
		skipLen:  0,
		start:    start,
		hdrLen:   hdrLen,
		codePos:  codePos,
		codeLen:  start - codePos,
	}
	if hdrLen == hdrLenLong {
		in.skipLen = binary.LittleEndian.Uint16(raw[14:16])
	}
	if int(in.size) <= hdrLen || start+int(in.size) > len(data) {
		return empty, ErrCorrupt
	}
	if !hasStubMarker(data[start+hdrLen : start+int(in.size)]) {
		return empty, ErrUnsupported
	}
	return in, nil
}

func hasStubMarker(stub []byte) bool {
	// Standard EXEPACK unpack stub starts with mov bp, ax; mov ax, es; add ax, 0x10.
	return bytes.HasPrefix(stub, []byte{0x8B, 0xE8, 0x8C, 0xC0, 0x05, 0x10, 0x00}) ||
		bytes.Contains(stub, []byte("Packed file is corrupt"))
}

func findRelocs(stub []byte, hdrLen int) (int, bool) {
	// Look for "Packed file is corrupt" followed immediately by the table.
	const marker = "Packed file is corrupt"
	if idx := bytes.Index(stub, []byte(marker)); idx >= 0 {
		off := idx + len(marker)
		if off <= len(stub) {
			return off, true
		}
	}
	// Fallback: match "mov si, imm16; push cs; pop ds" inside the stub.
	for i := hdrLen; i+5 <= len(stub); i++ {
		if stub[i] == 0xBE && stub[i+3] == 0x0E && stub[i+4] == 0x1F {
			off := int(binary.LittleEndian.Uint16(stub[i+1 : i+3]))
			if off >= hdrLen && off <= len(stub) {
				return off, true
			}
		}
	}
	return 0, false
}

func unpack(src []byte, destSize int) ([]byte, error) {
	out := make([]byte, destSize)
	srcPos := len(src)
	dstPos := destSize

	for srcPos > 0 && src[srcPos-1] == padByte {
		srcPos--
	}

	for {
		if srcPos < 3 {
			return nil, ErrCorrupt
		}
		cmd := src[srcPos-1]
		count := int(binary.LittleEndian.Uint16(src[srcPos-3 : srcPos-1]))
		srcPos -= 3

		switch cmd & opMask {
		case opFill:
			if srcPos < 1 || count > dstPos {
				return nil, ErrCorrupt
			}
			fill := src[srcPos-1]
			srcPos--
			for range count {
				dstPos--
				out[dstPos] = fill
			}
		case opCopy:
			if srcPos < count || count > dstPos {
				return nil, ErrCorrupt
			}
			dstPos -= count
			srcPos -= count
			copy(out[dstPos:dstPos+count], src[srcPos:srcPos+count])
		default:
			return nil, ErrCorrupt
		}

		if cmd&opFinal != 0 {
			break
		}
	}

	if srcPos > dstPos {
		return nil, ErrCorrupt
	}
	copy(out[:srcPos], src[:srcPos])
	return out, nil
}

func parseRelocs(buf []byte) ([]reloc, error) {
	pos := 0
	var out []reloc
	for bucket := range relocBuckets {
		if pos+2 > len(buf) {
			return nil, ErrCorrupt
		}
		count := int(binary.LittleEndian.Uint16(buf[pos : pos+2]))
		pos += 2
		seg := uint16(bucket * 0x1000) //nolint:mnd // 64 KB segment step
		if pos+count*2 > len(buf) {
			return nil, ErrCorrupt
		}
		for range count {
			off := binary.LittleEndian.Uint16(buf[pos : pos+2])
			pos += 2
			out = append(out, reloc{offset: off, segment: seg})
		}
	}
	return out, nil
}

func buildEXE(mz header, in info, code []byte, relocs []reloc) []byte {
	relocBytes := len(relocs) * 4
	hdrSize := mzMinHdrSize + relocBytes
	hdrParas := (hdrSize + mzParaSize - 1) / mzParaSize
	hdrBytes := hdrParas * mzParaSize

	total := hdrBytes + len(code)
	pages := (total + mzPageSize - 1) / mzPageSize
	lastPage := total % mzPageSize

	out := make([]byte, total)
	copy(out[0:2], "MZ")
	binary.LittleEndian.PutUint16(out[2:4], clampU16(lastPage))
	binary.LittleEndian.PutUint16(out[4:6], clampU16(pages))
	binary.LittleEndian.PutUint16(out[6:8], clampU16(len(relocs)))
	binary.LittleEndian.PutUint16(out[8:10], clampU16(hdrParas))
	binary.LittleEndian.PutUint16(out[10:12], mz.minAlloc)
	binary.LittleEndian.PutUint16(out[12:14], mz.maxAlloc)
	binary.LittleEndian.PutUint16(out[14:16], in.realSS)
	binary.LittleEndian.PutUint16(out[16:18], in.realSP)
	binary.LittleEndian.PutUint16(out[20:22], in.realIP)
	binary.LittleEndian.PutUint16(out[22:24], in.realCS)
	binary.LittleEndian.PutUint16(out[24:26], mzMinSize)

	for i, r := range relocs {
		off := mzMinSize + i*4
		binary.LittleEndian.PutUint16(out[off:off+2], r.offset)
		binary.LittleEndian.PutUint16(out[off+2:off+4], r.segment)
	}
	copy(out[hdrBytes:], code)
	return out
}

func clampU16(n int) uint16 {
	if n < 0 {
		return 0
	}
	if n > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(n)
}
