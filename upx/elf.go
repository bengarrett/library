package upx

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash"
	"hash/adler32"
	"math"
	"sort"
)

const (
	elfMagic          = "\x7fELF"
	elfClassOffset    = 4
	elfDataOffset     = 5
	elfClass32        = 1
	elfClass64        = 2
	elfLittleEndian   = 1
	elfHeader32Size   = 52
	elfHeader64Size   = 64
	elfPhdr32MinSize  = 32
	elfPhdr64MinSize  = 56
	elfLoadSegment    = 1
	elfExecPermission = 1

	loaderInfoSize  = 12
	programInfoSize = 12
	blockInfoSize   = 12
	blockAlign      = 4
	stubPointerSize = 8
	wordSizeBytes   = 4
)

type fileSpan struct {
	start int
	end   int
}

type elfLayout struct {
	entryOffset int
	execEnd     int
}

type elfStream struct {
	data       []byte
	format     byte
	fileSize   int
	totalPlain int
	packedHash hash.Hash32
	plainHash  hash.Hash32
	blocks     [][]byte
}

func isELF(data []byte) bool {
	return len(data) >= elfHeader32Size && string(data[:len(elfMagic)]) == elfMagic
}

func findELFHeader(data []byte) (header, bool) {
	offset := len(data) - wideHeaderSize - elfTrailerSize
	if offset < 0 {
		var zero header
		return zero, false
	}
	if string(data[offset:offset+magicSize]) != magicText {
		var zero header
		return zero, false
	}
	head, ok := parseHeader(data, offset)
	if !ok {
		var zero header
		return zero, false
	}
	if head.format != formatLinuxELF32 && head.format != formatLinuxELF64 {
		var zero header
		return zero, false
	}
	return head, true
}

func unpackELF(data []byte, head header) ([]byte, error) {
	err := validateELFHeader(data, head)
	if err != nil {
		return nil, err
	}
	overlayOff := int(binary.LittleEndian.Uint32(data[len(data)-elfTrailerSize:]))
	fileSize, err := readELFMeta(data, overlayOff, head.offset)
	if err != nil {
		return nil, err
	}
	if head.plainSize > maxImageSize || fileSize <= 0 || fileSize > maxImageSize {
		return nil, ErrTruncated
	}
	layout, err := parseELFLayout(data)
	if err != nil {
		return nil, err
	}
	stream := elfStream{
		data:       data,
		format:     head.format,
		fileSize:   fileSize,
		totalPlain: 0,
		packedHash: adler32.New(),
		plainHash:  adler32.New(),
		blocks:     nil,
	}
	firstStart := overlayOff + programInfoSize
	firstLimit := streamOneLimit(data, firstStart, layout.entryOffset)
	err = stream.readBlocks(firstStart, firstLimit)
	if err != nil {
		return nil, err
	}
	if stream.totalPlain < fileSize {
		secondStart := alignUp(layout.execEnd, blockAlign)
		err = stream.readBlocks(secondStart, head.offset)
		if err != nil {
			return nil, err
		}
	}
	if stream.totalPlain != fileSize || len(stream.blocks) == 0 {
		return nil, ErrFormat
	}
	if stream.packedHash.Sum32() != head.packedChecksum || stream.plainHash.Sum32() != head.plainChecksum {
		return nil, ErrFormat
	}
	return assembleELF(stream.blocks, fileSize)
}

func validateELFHeader(data []byte, head header) error {
	if !isELF(data) || len(data) < wideHeaderSize+elfTrailerSize {
		return ErrFormat
	}
	if data[elfDataOffset] != elfLittleEndian {
		return fmt.Errorf("%w: only little-endian intel linux elf is supported", ErrUnsupported)
	}
	class := data[elfClassOffset]
	if head.format == formatLinuxELF32 && class != elfClass32 {
		return ErrFormat
	}
	if head.format == formatLinuxELF64 && class != elfClass64 {
		return ErrFormat
	}
	return nil
}

func readELFMeta(data []byte, overlayOff, headerOff int) (int, error) {
	if overlayOff < loaderInfoSize || overlayOff+programInfoSize > headerOff {
		return 0, ErrFormat
	}
	loaderInfo := data[overlayOff-loaderInfoSize : overlayOff]
	if string(loaderInfo[4:8]) != magicText {
		return 0, ErrFormat
	}
	fileSize := int(binary.LittleEndian.Uint32(data[overlayOff+4 : overlayOff+8]))
	if fileSize <= 0 {
		return 0, ErrFormat
	}
	return fileSize, nil
}

func parseELFLayout(data []byte) (elfLayout, error) {
	var zero elfLayout
	entry, loads, err := parseELFProgramHeaders(data)
	if err != nil {
		return zero, err
	}
	for _, seg := range loads {
		if !seg.exec {
			continue
		}
		if entry < seg.vaddr || entry >= seg.vaddr+seg.size {
			continue
		}
		return elfLayout{
			entryOffset: seg.offset + (entry - seg.vaddr),
			execEnd:     seg.offset + seg.size,
		}, nil
	}
	return zero, ErrFormat
}

type elfSegment struct {
	offset int
	vaddr  int
	size   int
	exec   bool
}

func parseELFProgramHeaders(data []byte) (int, []elfSegment, error) {
	if data[elfClassOffset] == elfClass64 {
		return parseELF64ProgramHeaders(data)
	}
	if data[elfClassOffset] == elfClass32 {
		return parseELF32ProgramHeaders(data)
	}
	return 0, nil, ErrUnsupported
}

func parseELF64ProgramHeaders(data []byte) (int, []elfSegment, error) {
	if len(data) < elfHeader64Size {
		return 0, nil, ErrTruncated
	}
	entry := binary.LittleEndian.Uint64(data[24:32])
	phOff := binary.LittleEndian.Uint64(data[32:40])
	phSize := int(binary.LittleEndian.Uint16(data[54:56]))
	phCount := int(binary.LittleEndian.Uint16(data[56:58]))
	if phSize < elfPhdr64MinSize || phCount <= 0 || phOff > uint64(len(data)) {
		return 0, nil, ErrFormat
	}
	base := int(min(phOff, math.MaxInt))
	if phCount > (len(data)-base)/phSize {
		return 0, nil, ErrTruncated
	}
	var loads []elfSegment
	for i := range phCount {
		raw := data[base+i*phSize:]
		if binary.LittleEndian.Uint32(raw[0:4]) != elfLoadSegment {
			continue
		}
		flags := binary.LittleEndian.Uint32(raw[4:8])
		off := binary.LittleEndian.Uint64(raw[8:16])
		va := binary.LittleEndian.Uint64(raw[16:24])
		size := binary.LittleEndian.Uint64(raw[32:40])
		if off > math.MaxInt || va > math.MaxInt || size > math.MaxInt {
			return 0, nil, ErrFormat
		}
		loads = append(loads, elfSegment{
			offset: int(off),
			vaddr:  int(va),
			size:   int(size),
			exec:   flags&elfExecPermission != 0,
		})
	}
	if entry > math.MaxInt {
		return 0, nil, ErrFormat
	}
	return int(entry), loads, nil
}

func parseELF32ProgramHeaders(data []byte) (int, []elfSegment, error) {
	if len(data) < elfHeader32Size {
		return 0, nil, ErrTruncated
	}
	entry := int(binary.LittleEndian.Uint32(data[24:28]))
	phOff := int(binary.LittleEndian.Uint32(data[28:32]))
	phSize := int(binary.LittleEndian.Uint16(data[42:44]))
	phCount := int(binary.LittleEndian.Uint16(data[44:46]))
	if phSize < elfPhdr32MinSize || phCount <= 0 || phOff < 0 || phOff > len(data) {
		return 0, nil, ErrFormat
	}
	if phCount > (len(data)-phOff)/phSize {
		return 0, nil, ErrTruncated
	}
	var loads []elfSegment
	for i := range phCount {
		raw := data[phOff+i*phSize:]
		if binary.LittleEndian.Uint32(raw[0:4]) != elfLoadSegment {
			continue
		}
		off := int(binary.LittleEndian.Uint32(raw[4:8]))
		va := int(binary.LittleEndian.Uint32(raw[8:12]))
		size := int(binary.LittleEndian.Uint32(raw[16:20]))
		flags := binary.LittleEndian.Uint32(raw[24:28])
		loads = append(loads, elfSegment{
			offset: off,
			vaddr:  va,
			size:   size,
			exec:   flags&elfExecPermission != 0,
		})
	}
	return entry, loads, nil
}

func streamOneLimit(data []byte, start, entryOff int) int {
	if entryOff >= start+stubPointerSize && entryOff <= len(data) {
		ptrStart := int(binary.LittleEndian.Uint32(data[entryOff-stubPointerSize : entryOff-wordSizeBytes]))
		ptrSelf := int(binary.LittleEndian.Uint32(data[entryOff-wordSizeBytes : entryOff]))
		if ptrStart == start && ptrSelf == entryOff-wordSizeBytes {
			return entryOff - stubPointerSize
		}
	}
	return entryOff
}

func (s *elfStream) readBlocks(start, limit int) error {
	if start < 0 || limit > len(s.data) || start > limit {
		return ErrTruncated
	}
	pos := start
	for pos+blockInfoSize <= limit && s.totalPlain < s.fileSize {
		head := s.data[pos : pos+blockInfoSize]
		plainSize := int(binary.LittleEndian.Uint32(head[0:4]))
		packedSize := int(binary.LittleEndian.Uint32(head[4:8]))
		method := head[8]
		filter := head[9]
		filterTag := head[10]
		pos += blockInfoSize
		if plainSize == 0 {
			return nil
		}
		if plainSize < 0 || packedSize <= 0 || plainSize > s.fileSize-s.totalPlain {
			return ErrFormat
		}
		if pos+packedSize > limit {
			return ErrTruncated
		}
		packed := s.data[pos : pos+packedSize]
		pos += packedSize
		plain, err := s.decodeBlock(packed, plainSize, packedSize, method, filter, filterTag)
		if err != nil {
			return err
		}
		s.totalPlain += plainSize
		s.blocks = append(s.blocks, plain)
	}
	return nil
}

func (s *elfStream) decodeBlock(
	packed []byte, plainSize, packedSize int, method, filter, filterTag byte,
) ([]byte, error) {
	_, _ = s.packedHash.Write(packed)
	var plain []byte
	var err error
	if packedSize == plainSize {
		plain = bytes.Clone(packed)
	} else {
		plain, err = inflate(packed, plainSize, method)
		if err != nil {
			return nil, err
		}
	}
	if filter != filterNone {
		err = unfilter(plain, filter, filterTag, s.format, math.MaxInt)
		if err != nil {
			return nil, err
		}
	}
	_, _ = s.plainHash.Write(plain)
	return plain, nil
}

func assembleELF(blocks [][]byte, fileSize int) ([]byte, error) {
	hdr := blocks[0]
	if len(hdr) > fileSize {
		return nil, ErrFormat
	}
	_, loads, err := parseELFProgramHeaders(hdr)
	if err != nil {
		return nil, err
	}
	out := make([]byte, fileSize)
	copy(out, hdr)
	targets, err := elfWriteSpans(loads, len(hdr), fileSize)
	if err != nil {
		return nil, err
	}
	copyAcrossSpans(out, targets, blocks[1:])
	return out, nil
}

func elfWriteSpans(loads []elfSegment, headerLen, fileSize int) ([]fileSpan, error) {
	var spans []fileSpan
	for _, seg := range loads {
		if seg.size <= 0 {
			continue
		}
		end := seg.offset + seg.size
		if seg.offset < 0 || end < seg.offset || end > fileSize {
			return nil, ErrFormat
		}
		spans = append(spans, fileSpan{start: seg.offset, end: end})
	}
	sort.Slice(spans, func(i, j int) bool {
		return spans[i].start < spans[j].start
	})
	cursor := headerLen
	var dataSpans, gapSpans []fileSpan
	for _, span := range spans {
		if span.end <= cursor {
			continue
		}
		if span.start > cursor {
			gapSpans = append(gapSpans, fileSpan{start: cursor, end: span.start})
			cursor = span.start
		}
		dataSpans = append(dataSpans, fileSpan{start: cursor, end: span.end})
		cursor = span.end
	}
	if cursor < fileSize {
		gapSpans = append(gapSpans, fileSpan{start: cursor, end: fileSize})
	}
	return append(dataSpans, gapSpans...), nil
}

func copyAcrossSpans(dst []byte, targets []fileSpan, blocks [][]byte) {
	index := 0
	offset := 0
	for _, block := range blocks {
		rem := block
		for len(rem) > 0 && index < len(targets) {
			span := targets[index]
			avail := (span.end - span.start) - offset
			count := min(len(rem), avail)
			copy(dst[span.start+offset:], rem[:count])
			rem = rem[count:]
			offset += count
			if span.start+offset == span.end {
				index++
				offset = 0
			}
		}
	}
}

func alignUp(value, align int) int {
	rem := value % align
	if rem == 0 {
		return value
	}
	return value + (align - rem)
}
