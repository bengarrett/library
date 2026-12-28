// Package lzexe decompresses MS-DOS executables packed with Fabrice Bellard's
// LZEXE v0.90 (LZ09) and v0.91 (LZ91).
//
// Format reference:
//   - [Archive Team]
//
// [Archive Team]: https://fileformats.archiveteam.org/wiki/LZEXE
package lzexe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

var (
	ErrFormat    = errors.New("lzexe: invalid executable")
	ErrTruncated = errors.New("lzexe: truncated data")
)

const (
	mzMagic    = 0x5A4D // "MZ"
	mzSize     = 0x1C   // DOS header size
	sigOff     = 0x1C   // where "LZ09" or "LZ91" sits
	sigLen     = 4
	sig09      = "LZ09"
	sig91      = "LZ91"
	stub91Sig  = "\x06\x0e\x1f\x8b\x0e\x0c\x00\x8b\xf1\x4e\x89\xf7\x8c\xdb\x03\x1e\x0a\x00\x8e\xc3\xfd\xf3\xa4"
	infoSize   = 0x10 // program details block
	wordSize   = 2
	relocSize  = 4 // offset and segment pair
	paraSize   = 16
	pageSize   = 512
	relocOff09 = 0x19D // LZ09 fixup list start
	relocOff91 = 0x158 // LZ91 fixup list start
	segStep09  = 0x1000
	segShift   = 4
	segMask91  = 0x0F00
	offMask91  = 0x0FFF
	maxOutput  = 16 << 20
	bitsPerRef = 16
	growFactor = 2
	minSpan    = 2
	shortBase  = 0x100
	longBase   = 0x2000
	longShift  = 5
	longLenMsk = 0x07
	longDstMsk = 0xF8
)

// IsEXE reports whether data looks like an LZEXE program.
func IsEXE(data []byte) bool {
	return detectSig(data) != ""
}

func detectSig(data []byte) string {
	if len(data) < sigOff+sigLen {
		return ""
	}
	if binary.LittleEndian.Uint16(data[0:2]) != mzMagic {
		return ""
	}
	sig := string(data[sigOff : sigOff+sigLen])
	if sig == sig09 || sig == sig91 {
		return sig
	}
	hdr := readHeader(data)
	ip := int(binary.LittleEndian.Uint16(data[0x14:0x16]))
	entry := (int(hdr.headerParas)+int(hdr.codeSeg))*paraSize + ip
	if entry >= mzSize && entry+len(stub91Sig) <= len(data) &&
		string(data[entry:entry+len(stub91Sig)]) == stub91Sig {
		return sig91
	}
	return ""
}

// Open reads and decompresses the named LZEXE executable.
func Open(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("lzexe: %w", err)
	}
	defer f.Close()
	return Read(f)
}

// Read reads and decompresses an LZEXE executable from r.
func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("lzexe: %w", err)
	}
	return Decompress(data)
}

// Decompress unpacks an LZEXE program back into a normal MS-DOS executable.
func Decompress(data []byte) ([]byte, error) {
	sig := detectSig(data)
	if sig == "" {
		return nil, ErrFormat
	}
	hdr := readHeader(data)
	stub := (int(hdr.headerParas) + int(hdr.codeSeg)) * paraSize
	if stub < 0 || stub+infoSize > len(data) {
		return nil, ErrTruncated
	}
	inf := readInfo(data[stub:])
	codeOff := (int(hdr.headerParas) + int(hdr.codeSeg) - int(inf.packedParas)) * paraSize
	if codeOff < mzSize || codeOff > stub {
		return nil, ErrFormat
	}
	table, err := readRelocs(data, stub, inf, sig == sig09)
	if err != nil {
		return nil, err
	}
	code, err := unpack(data[codeOff:stub])
	if err != nil {
		return nil, err
	}
	var tail []byte
	if end := stub + int(inf.stubSize); end > stub && end < len(data) {
		tail = data[end:]
	}
	return build(hdr, inf, table, code, tail), nil
}

type header struct {
	headerParas uint16 // header size in 16-byte paragraphs
	maxMemory   uint16 // maximum extra memory paragraphs requested
	codeSeg     uint16 // initial code segment relative to load address
	overlay     uint16 // overlay number (0 for the main program)
}

func readHeader(b []byte) header {
	le := binary.LittleEndian.Uint16
	return header{
		headerParas: le(b[0x08:0x0A]),
		maxMemory:   le(b[0x0C:0x0E]),
		codeSeg:     le(b[0x16:0x18]),
		overlay:     le(b[0x1A:0x1C]),
	}
}

type info struct {
	entryOffset uint16 // original starting offset (IP)
	entrySeg    uint16 // original starting segment (CS)
	stackOffset uint16 // original stack offset (SP)
	stackSeg    uint16 // original stack segment (SS)
	packedParas uint16 // compressed code size in 16-byte paragraphs
	extraParas  uint16 // extra memory paragraphs to keep allocated
	stubSize    uint16 // decompression stub size in bytes
}

func readInfo(b []byte) info {
	le := binary.LittleEndian.Uint16
	return info{
		entryOffset: le(b[0x00:0x02]),
		entrySeg:    le(b[0x02:0x04]),
		stackOffset: le(b[0x04:0x06]),
		stackSeg:    le(b[0x06:0x08]),
		packedParas: le(b[0x08:0x0A]),
		extraParas:  le(b[0x0A:0x0C]),
		stubSize:    le(b[0x0C:0x0E]),
	}
}

type reloc struct {
	offset  uint16 // offset within the segment
	segment uint16 // segment relative to the program load address
}

func readRelocs(data []byte, stub int, inf info, v09 bool) ([]reloc, error) {
	if v09 {
		return relocs09(data, stub+relocOff09)
	}
	end := stub + int(inf.stubSize)
	if end > len(data) || end < stub+relocOff91 {
		end = len(data)
	}
	return relocs91(data[stub+relocOff91 : end])
}

func relocs09(data []byte, pos int) ([]reloc, error) {
	const countPerSeg = 16
	if pos > len(data) {
		return nil, ErrTruncated
	}
	src := data[pos:]
	var out []reloc
	p := 0
	for seg := range uint16(countPerSeg) {
		if p+wordSize > len(src) {
			return nil, ErrTruncated
		}
		n := int(binary.LittleEndian.Uint16(src[p : p+wordSize]))
		p += wordSize
		for range n {
			if p+wordSize > len(src) {
				return nil, ErrTruncated
			}
			off := binary.LittleEndian.Uint16(src[p : p+wordSize])
			p += wordSize
			out = append(out, reloc{offset: off, segment: seg * segStep09})
		}
	}
	return out, nil
}

func relocs91(src []byte) ([]reloc, error) {
	var out []reloc
	var off, seg uint16
	p := 0
	for {
		if p >= len(src) {
			return nil, ErrTruncated
		}
		b := src[p]
		p++
		if b != 0 {
			off, seg = addReloc(off, seg, uint16(b))
			out = append(out, reloc{offset: off, segment: seg})
			continue
		}
		if p+wordSize > len(src) {
			return nil, ErrTruncated
		}
		d := binary.LittleEndian.Uint16(src[p : p+wordSize])
		p += wordSize
		switch d {
		case 0:
			seg += offMask91
		case 1:
			return out, nil
		default:
			off, seg = addReloc(off, seg, d)
			out = append(out, reloc{offset: off, segment: seg})
		}
	}
}

func addReloc(off, seg, delta uint16) (uint16, uint16) {
	sum := uint32(off) + uint32(delta)
	seg += uint16((sum >> segShift) & segMask91)
	off = uint16(sum & offMask91)
	return off, seg
}

type bits struct {
	src  []byte
	pos  int
	buf  uint16
	left int
}

func newBits(src []byte) (*bits, error) {
	if len(src) < wordSize {
		return nil, ErrTruncated
	}
	return &bits{
		src:  src,
		pos:  wordSize,
		buf:  binary.LittleEndian.Uint16(src[0:wordSize]),
		left: bitsPerRef,
	}, nil
}

func (b *bits) bit() (uint16, error) {
	v := b.buf & 1
	b.buf >>= 1
	b.left--
	if b.left == 0 {
		if b.pos+wordSize > len(b.src) {
			return 0, ErrTruncated
		}
		b.buf = binary.LittleEndian.Uint16(b.src[b.pos : b.pos+wordSize])
		b.pos += wordSize
		b.left = bitsPerRef
	}
	return v, nil
}

func (b *bits) byte() (byte, error) {
	if b.pos >= len(b.src) {
		return 0, ErrTruncated
	}
	v := b.src[b.pos]
	b.pos++
	return v, nil
}

func unpack(src []byte) ([]byte, error) {
	br, err := newBits(src)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(src)*growFactor)
	for {
		flag, err := br.bit()
		if err != nil {
			return nil, err
		}
		if flag == 1 {
			c, err := br.byte()
			if err != nil {
				return nil, err
			}
			out = append(out, c)
			continue
		}
		span, dist, done, err := nextMatch(br)
		if err != nil {
			return nil, err
		}
		if done {
			return out, nil
		}
		if span == 0 {
			continue
		}
		if len(out)+span > maxOutput {
			return nil, ErrFormat
		}
		out, err = copyMatch(out, dist, span)
		if err != nil {
			return nil, err
		}
	}
}

func nextMatch(br *bits) (int, int, bool, error) {
	kind, err := br.bit()
	if err != nil {
		return 0, 0, false, err
	}
	if kind == 0 {
		hi, err := br.bit()
		if err != nil {
			return 0, 0, false, err
		}
		lo, err := br.bit()
		if err != nil {
			return 0, 0, false, err
		}
		off, err := br.byte()
		if err != nil {
			return 0, 0, false, err
		}
		return int(hi<<1|lo) + minSpan, int(off) - shortBase, false, nil
	}
	b0, err := br.byte()
	if err != nil {
		return 0, 0, false, err
	}
	b1, err := br.byte()
	if err != nil {
		return 0, 0, false, err
	}
	span := int(b1 & longLenMsk)
	dist := (int(b1&longDstMsk) << longShift) | int(b0) - longBase
	if span != 0 {
		return span + minSpan, dist, false, nil
	}
	ext, err := br.byte()
	if err != nil {
		return 0, 0, false, err
	}
	switch ext {
	case 0:
		return 0, 0, true, nil
	case 1:
		return 0, 0, false, nil
	default:
		return int(ext) + 1, dist, false, nil
	}
}

func copyMatch(out []byte, dist, span int) ([]byte, error) {
	pos := len(out) + dist
	if pos < 0 {
		return nil, ErrFormat
	}
	for i := range span {
		out = append(out, out[pos+i])
	}
	return out, nil
}

func clampU16(v int) uint16 {
	if v <= 0 {
		return 0
	}
	if v > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(v)
}

func build(hdr header, inf info, table []reloc, code, tail []byte) []byte {
	hdrBytes := mzSize + len(table)*relocSize
	hdrSize := ((hdrBytes + pageSize - 1) / pageSize) * pageSize
	total := hdrSize + len(code) + len(tail)

	out := make([]byte, total)
	copy(out[hdrSize:], code)
	copy(out[hdrSize+len(code):], tail)

	codeParas := (len(code) + paraSize - 1) / paraSize
	minAlloc := uint16(0)
	if delta := int(inf.packedParas) + int(inf.extraParas) - codeParas; delta > 0 {
		minAlloc = clampU16(delta)
	}
	maxAlloc := hdr.maxMemory
	if maxAlloc < minAlloc {
		maxAlloc = math.MaxUint16
	}

	pages := (total + pageSize - 1) / pageSize
	lastPage := total % pageSize
	if lastPage == 0 && total > 0 {
		lastPage = pageSize
	}

	put := binary.LittleEndian.PutUint16
	put(out[0x00:0x02], mzMagic)
	put(out[0x02:0x04], clampU16(lastPage))
	put(out[0x04:0x06], clampU16(pages))
	put(out[0x06:0x08], clampU16(len(table)))
	put(out[0x08:0x0A], clampU16(hdrSize/paraSize))
	put(out[0x0A:0x0C], minAlloc)
	put(out[0x0C:0x0E], maxAlloc)
	put(out[0x0E:0x10], inf.stackSeg)
	put(out[0x10:0x12], inf.stackOffset)
	put(out[0x12:0x14], 0)
	put(out[0x14:0x16], inf.entryOffset)
	put(out[0x16:0x18], inf.entrySeg)
	put(out[0x18:0x1A], mzSize)
	put(out[0x1A:0x1C], hdr.overlay)

	for i, r := range table {
		off := mzSize + i*relocSize
		put(out[off:off+wordSize], r.offset)
		put(out[off+wordSize:off+relocSize], r.segment)
	}
	return out
}
