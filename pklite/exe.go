// The EXE support in this file is derived from the PKLITE module of Deark by
// Jason Summers, https://github.com/jsummers/deark. See the copyright notice
// and MIT license in pklite.go.

package pklite

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
)

const (
	paragraph  = 16
	pageSize   = 512
	headerSize = 28    // "MZ" signature header minimum length
	mzSize     = 2     // "MZ" signature bytes omitted from stored headers
	entrypoint = 1000  // the most bytes read from the entry point
	pspSize    = 0x100 // DOS Program Segment Prefix (256 bytes)
	footerSize = 8     // saved registers (SS, SP, CS, IP)
	uint16Mask = 0xffff

	// PKLITE header signature.
	signature = "PKLITE"
	sigOffset = 0x1e // offset of "PKLITE" in MZ header
	sigSize   = 6

	// Decompressor stub detection.
	cpSearch   = 120  // max bytes from entry point to search for copier
	cpDecomp   = 7    // offset of decompressor IP in copier pattern
	decompSize = 6    // length of std/mov/push/add-bx prefix
	largeSig   = 60   // tail bytes before end of stub to search for table
	modeSmall  = 0x09 // small-compression marker byte
	modeLarge  = 0x18 // large-compression marker byte
	opPushAX   = 0x50 // 8086 "push ax" opcode
	opMovAX    = 0xb8 // 8086 "mov ax, imm16" opcode

	// Saved register offsets in footer.
	footSS = 0
	footSP = 2
	footCS = 4
	footIP = 6

	// Long relocation table markers.
	relocEntrySize = 4
	relocStop      = 0xffff
	relocStep      = 0x0fff
	maxRelocs      = 65535

	// MZ header field byte offsets.
	hdrLastPage = 2
	hdrPages    = 4
	hdrRelocs   = 6
	hdrParas    = 8
	hdrMinAlloc = 10
	hdrMaxAlloc = 12
	hdrSS       = 14
	hdrSP       = 16
	hdrCsum     = 18
	hdrIP       = 20
	hdrCS       = 22
	hdrRelocPos = 24
)

// header is the MZ header of a DOS executable.
type header struct {
	lastPage    uint16 // bytes used in the last 512-byte page
	pages       uint16 // total 512-byte pages in the file
	entries     uint16 // number of relocation entries
	size        uint16 // header size in 16-byte paragraphs
	minimum     uint16 // minimum extra paragraphs needed
	maximum     uint16 // maximum extra paragraphs requested
	segment     uint16 // initial stack segment
	pointer     uint16 // initial stack pointer
	checksum    uint16 // header checksum
	instruction uint16 // initial instruction pointer
	code        uint16 // initial code segment
	relocation  uint16 // file offset of the relocation table

	start int // file offset of the code
	end   int // file offset of the end of the code
	entry int // file offset of the entry point
}

// le16 reads a little-endian uint16 from b at offset i.
func le16(b []byte, i int) uint16 { return uint16(b[i]) | uint16(b[i+1])<<8 }

// put16 appends v as a little-endian uint16 to b.
func put16(b []byte, v int) []byte {
	return binary.LittleEndian.AppendUint16(b, uint16(v&uint16Mask))
}

// readHeader reads the MZ header from the data.
func readHeader(data []byte) (header, bool) {
	var h header
	if len(data) < headerSize ||
		(data[0] != 'M' || data[1] != 'Z') && (data[0] != 'Z' || data[1] != 'M') {
		return h, false
	}

	h.lastPage, h.pages, h.entries =
		le16(data, hdrLastPage), le16(data, hdrPages), le16(data, hdrRelocs)
	h.size, h.minimum, h.maximum =
		le16(data, hdrParas), le16(data, hdrMinAlloc), le16(data, hdrMaxAlloc)
	h.segment, h.pointer, h.checksum =
		le16(data, hdrSS), le16(data, hdrSP), le16(data, hdrCsum)
	h.instruction, h.code, h.relocation =
		le16(data, hdrIP), le16(data, hdrCS), le16(data, hdrRelocPos)
	h.start = int(h.size) * paragraph
	h.end = int(h.pages) * pageSize
	if h.lastPage > 0 && h.pages > 0 {
		h.end = (int(h.pages)-1)*pageSize + int(h.lastPage)
	}

	cs := int(h.code)
	if cs > math.MaxInt16 {
		cs -= math.MaxUint16 + 1
	}
	h.entry = h.start +
		cs*paragraph +
		int(h.instruction)

	return h, true
}

// IsEXE reports whether data looks like a PKLITE compressed EXE file.
func IsEXE(data []byte) bool {
	h, ok := readHeader(data)
	if !ok {
		return false
	}
	if len(data) >= sigOffset+sigSize &&
		bytes.Equal(data[sigOffset:sigOffset+sigSize], []byte(signature)) {
		return true
	}
	_, err := analyze(data, h)
	return err == nil
}

// find searches mem between from and to for pattern, returning its index or -1.
// A question mark in pattern matches any byte.
func find(data []byte, from, to int, pattern string) int {
	from = max(from, 0)
	to = min(to, len(data))
	for i := from; i+len(pattern) <= to; i++ {
		ok := true
		for j := range len(pattern) {
			if pattern[j] != '?' && data[i+j] != pattern[j] {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

// params are the compression parameters found in the executable.
type params struct {
	dataPos int  // file offset of the compressed data
	large   bool // use large EXE compression codes
	extra   bool // use extra literal obfuscation
}

// analyze finds the offset of the compressed data and the compression type.
func analyze(data []byte, h header) (params, error) {
	// The decompressor is a small program with the locations
	// and sizes of its parts stored as machine code operands,
	// so known byte patterns are searched for.
	// Unscrambled v1.00 to v1.15 decompressors are supported.
	const format = "pklite exe analyze compressed data %s: %w"
	var p params
	if h.entry < 0 || h.entry >= len(data) {
		return p, ErrUnsupported
	}

	ep := data[h.entry:min(len(data), h.entry+entrypoint)]
	// offset turns a program offset into an offset inside ep.
	offset := func(ip int) int {
		return max(h.start+ip-pspSize-h.entry, 0)
	}

	decompressor, dataIP, err := findDecompressor(ep, offset)
	if err != nil {
		return p, err
	}

	p.dataPos = h.entry + offset(dataIP)
	end := p.dataPos - h.entry // the approximate end of the decompressor
	if p.dataPos <= 0 || p.dataPos >= len(data) || end > len(ep) {
		return p, fmt.Errorf(format, "position", ErrVariant)
	}

	p.extra, err = extra(ep, decompressor, end)
	if err != nil {
		return p, err
	}

	p.large, err = large(ep, end)
	if err != nil {
		return p, err
	}
	return p, nil
}

// findDecompressor locates the decompressor stub and its data segment offset.
func findDecompressor(data []byte, offset func(int) int) (int, int, error) {
	const format = "pklite exe find decompressor %s: %w"
	// copier: mov cx,N; xor di,di; push di; mov si,DECOMPRESSOR; cld; rep movsw; retf
	copier := find(data, 0, cpSearch, "\xb9??\x33\xff\x57\xbe??\xfc\xf3\xa5\xcb")
	if copier < 0 {
		return 0, 0, fmt.Errorf(format, "copier not found", ErrVariant)
	}

	decompressor := offset(int(le16(data, copier+cpDecomp)))
	if decompressor+8 > len(data) {
		return 0, 0, fmt.Errorf(format, "decompressor not found", ErrVariant)
	}

	switch {
	case find(data, decompressor, decompressor+decompSize, "\xfd\x8c\xdb\x53\x83\xc3") == decompressor:
		return decompressor, int(data[decompressor+decompSize]) * paragraph, nil
	case find(data, decompressor, decompressor+decompSize, "\xfd\x8c\xdb\x53\x81\xc3") == decompressor:
		return decompressor, int(le16(data, decompressor+decompSize)) * paragraph, nil
	default:
		return 0, 0, fmt.Errorf(format, "decompressor not recognized", ErrVariant)
	}
}

// extra reports whether the decompressor uses extra literal obfuscation.
func extra(data []byte, decompressor, end int) (bool, error) {
	const format = "pklite exe detect extra %s: %w"
	// the extra compression obfuscates the literal bytes with the bit count.
	if find(data, decompressor, end, "\xad\x95\xb2\x10\x72\x08\xa4\xd1\xed\x4a\x74") >= 0 {
		return false, nil
	}

	i := find(data, decompressor, end, "\xad\x95\xb2\x10\x72?\xac??\xaa\xd1\xed\x4a\x74")
	if i >= 0 && data[i+5] == 0x0b && data[i+7] == 0x32 && data[i+8] == 0xc2 {
		return true, nil
	}
	return false, fmt.Errorf(format, "compression variant", ErrVariant)
}

// large reports whether the decompressor uses large compression codes.
func large(data []byte, end int) (bool, error) {
	const format = "pklite exe detect large %s: %w"
	const pattern = "\x01\x02\x00\x00\x03\x04\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x07\x08\x09\x0a\x0b"
	i := find(data, end-largeSig, end, pattern)
	if i <= 0 {
		return false, fmt.Errorf(format, "v1.20 compression", ErrVariant)
	}

	switch data[i-1] {
	case modeSmall:
		return false, nil
	case modeLarge:
		return true, nil
	default:
		return false, fmt.Errorf(format, "compression type", ErrVariant)
	}
}

// original returns the original EXE from the PKLITE compressed EXE.
func original(data []byte) ([]byte, error) {
	const format = "pklite exe decompress exe %s: %w"
	h, ok := readHeader(data)
	if !ok || !IsEXE(data) {
		return nil, ErrUnsupported
	}

	if h.end > len(data) || h.end < h.start {
		return nil, fmt.Errorf(format, "bad file size", ErrCorrupt)
	}

	p, err := analyze(data, h)
	if err != nil {
		return nil, err
	}

	code, pos, err := decode(data[:h.end], p.dataPos,
		options{large: p.large, extra: p.extra, prehistory: false})
	if err != nil {
		return nil, err
	}

	// the compressed relocation table, then the footer of the registers
	table, pos, err := relocations(data[:max(h.end-footerSize, 0)], pos, p.extra)
	if err != nil && h.end < len(data) {
		// Some modified-header PKLITE executables leave lastPage 1 byte short,
		// placing the relocation terminator and 8-byte footer at h.end+1.
		h.end++
		code, pos, err = decode(data[:h.end], p.dataPos,
			options{large: p.large, extra: p.extra, prehistory: false})
		if err != nil {
			return nil, err
		}
		table, pos, err = relocations(data[:max(h.end-footerSize, 0)], pos, p.extra)
	}
	if err != nil {
		return nil, err
	}

	if h.end-pos < footerSize {
		return nil, fmt.Errorf(format, "missing footer", ErrCorrupt)
	}

	footer := data[pos:]
	registers := regs{
		ss: le16(footer, footSS),
		sp: le16(footer, footSP),
		cs: le16(footer, footCS),
		ip: le16(footer, footIP),
	}

	var header []byte
	if !p.extra { // the extra compression does not store the original header
		header = h.copy(data, registers, len(table)/relocEntrySize)
	}
	if header == nil {
		header = h.reconstruct(data, registers, len(table)/relocEntrySize, code)
	}
	g, _ := readHeader(header)
	relocPos := max(int(g.relocation), headerSize)

	out := make([]byte, 0, g.start+len(code))
	out = append(out, header[:min(len(header), relocPos)]...)
	out = append(out, make([]byte, max(relocPos-len(out), 0))...)
	out = append(out, table...)
	out = append(out, make([]byte, max(g.start-len(out), 0))...)
	out = append(out, code...)
	if over := len(data) - h.end; over > 0 && len(out) == g.end {
		out = append(out, data[h.end:]...)
	}

	return out, nil
}

// regs holds the saved SS, SP, CS, and IP registers from the EXE footer.
type regs struct{ ss, sp, cs, ip uint16 }

// relocations decodes the compressed relocation table starting at pos.
// It returns the MZ relocation bytes and the offset after the table.
// Set long to true for extra compression files.
func relocations(data []byte, pos int, long bool) ([]byte, int, error) {
	const format = "pklite exe compressed relocation table: %w"
	if long {
		return readLong(data, pos)
	}

	var table []byte
	for {
		if pos >= len(data) {
			return nil, 0, fmt.Errorf(format, ErrTruncated)
		}
		count := int(data[pos])
		pos++
		if count == 0 {
			return table, pos, nil
		}
		if len(table)/4+count > maxRelocs || pos+2+count*2 > len(data) {
			return nil, 0, fmt.Errorf(format, ErrCorrupt)
		}
		seg := le16(data, pos)
		pos += 2
		for range count {
			table = binary.LittleEndian.AppendUint16(append(table, data[pos], data[pos+1]), seg)
			pos += 2
		}
	}
}

// copy returns a copy of the original EXE header stored after the relocation table.
// It returns nil if the header is missing or invalid.
func (h header) copy(data []byte, reg regs, relocs int) []byte {
	pos := int(h.relocation) + relocEntrySize*int(h.entries)
	n := h.start - pos
	if n < headerSize-mzSize || pos+n > len(data) {
		return nil
	}

	if rp := int(le16(data, pos+hdrRelocPos-mzSize)); rp >= headerSize && rp < mzSize+n {
		n = rp - mzSize
	}

	if le16(data, pos) >= pageSize || le16(data, pos+hdrPages-mzSize) == 0 {
		return nil
	}

	b := append([]byte{'M', 'Z'}, data[pos:pos+n]...)
	if len(b) < headerSize {
		return nil
	}

	g, _ := readHeader(b)
	if g.segment != reg.ss || g.pointer != reg.sp ||
		g.code != reg.cs || g.instruction != reg.ip ||
		int(g.entries) != relocs {
		return nil
	}
	return b
}

// reconstruct builds a header when the original is not stored.
// The memory allocation values are estimated from the compressed file.
func (h header) reconstruct(data []byte, reg regs, relocs int, code []byte) []byte {
	minMem, maxMem := int(h.minimum), int(h.maximum)
	if maxMem == 0 {
		maxMem = 0xffff
	}

	// the decompressor loads the size of the program in paragraphs at the entry point
	if ep := h.entry; ep >= 0 && ep+3 <= len(data) {
		i := ep
		if data[i] == opPushAX {
			i++
		}
		if data[i] == opMovAX && i+3 <= len(data) {
			if n := int(le16(data, i+1))*paragraph + pspSize - len(code); n >= 0 {
				minMem = (n + paragraph - 1) / paragraph
			}
		}
	}
	maxMem = max(maxMem, minMem)

	start := (headerSize + relocs*4 + paragraph - 1) / paragraph * paragraph
	end := start + len(code)
	b := []byte{'M', 'Z'}
	for _, v := range []int{
		end % pageSize, (end + pageSize - 1) / pageSize, relocs, start / paragraph,
		minMem, maxMem, int(reg.ss), int(reg.sp), 0, int(reg.ip), int(reg.cs), headerSize, 0,
	} {
		b = put16(b, v)
	}
	return b
}

// readLong reads the long relocation table used by extra compression.
func readLong(data []byte, pos int) ([]byte, int, error) {
	const format = "pklite exe long relocation table: %w"
	var table []byte
	seg := 0
	for {
		if pos+2 > len(data) {
			return nil, 0, fmt.Errorf(format, ErrTruncated)
		}

		count := int(le16(data, pos))
		pos += 2
		if count == relocStop {
			return table, pos, nil
		}

		if seg > 0xffff || len(table)/4+count > maxRelocs || pos+count*2 > len(data) {
			return nil, 0, fmt.Errorf(format, ErrCorrupt)
		}

		for range count {
			table = binary.LittleEndian.AppendUint16(
				append(table, data[pos], data[pos+1]), uint16(seg&uint16Mask))
			pos += 2
		}

		seg += relocStep
	}
}
