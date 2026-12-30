package upx

import (
	"encoding/binary"
	"math"
)

const (
	dosMagic        = 0x5A4D // "MZ"
	dosHeaderSize   = 28
	pageSize        = 512
	paraSize        = 16
	fixupTableStart = 0x20 // normalized relocation table offset used by UPX
	maxExtraMemory  = 0xFFFF

	// Stub trailer flags stored in the final byte before any overlay.
	flagNoFixups = 0x01 // original executable has no relocations
	flagFarJump  = 0x02 // entry point uses a far jump with segment + offset
	flagHasSS    = 0x04 // original stack segment is stored in the trailer
	flagHasSP    = 0x08 // original stack pointer is stored in the trailer
	flagHasMin   = 0x10 // original minimum extra memory is stored in the trailer

	// Stub trailer opcode markers used to recover the original entry point.
	farJump     = 0xEA
	movAX       = 0xB8
	pushAX      = 0x50
	farReturn   = 0xCB
	pushBP      = 0x55
	addBPOpcode = 0x81
	addBPModRM  = 0xC5
	jumpSize    = 5
	addBPSize   = 5 // 81 C5 <seg:2> 55
	wordSize    = 2

	// Delta-encoded relocation stream constants.
	skipMarker      = 1
	skipStride      = 0xFE
	fixupSize       = 4
	fixupHeaderSize = 8
	wrapRecordSize  = 4
	footerSize      = 2
)

type metadata struct {
	stackSeg  uint16
	stackPtr  uint16
	codeSeg   uint16
	codePtr   uint16
	minMemory uint16
	hasFixups bool
	overlay   []byte
}

type fixup struct {
	offset  uint16
	segment uint16
}

func rebuildEXE(data []byte, head header, plain []byte) ([]byte, error) {
	meta, err := readMetadata(data, head)
	if err != nil {
		return nil, err
	}
	image := plain
	var fixups []fixup
	if meta.hasFixups {
		image, fixups, err = extractFixups(plain)
		if err != nil {
			return nil, err
		}
	}
	if len(fixups) > math.MaxUint16 {
		return nil, ErrFormat
	}
	tableEnd := fixupTableStart + len(fixups)*fixupSize
	headerParas := (tableEnd + paraSize - 1) / paraSize
	headerSize := headerParas * paraSize
	if headerParas > math.MaxUint16 || headerSize+len(image)+len(meta.overlay) > maxOutput {
		return nil, ErrFormat
	}

	total := headerSize + len(image)
	pages := (total + pageSize - 1) / pageSize
	lastPage := total % pageSize
	if pages > math.MaxUint16 {
		return nil, ErrFormat
	}

	out := make([]byte, headerSize+len(image)+len(meta.overlay))
	writeDOSHeader(out, pages, lastPage, len(fixups), headerParas, meta)
	for i, entry := range fixups {
		pos := fixupTableStart + i*fixupSize
		binary.LittleEndian.PutUint16(out[pos:pos+2], entry.offset)
		binary.LittleEndian.PutUint16(out[pos+2:pos+4], entry.segment)
	}
	copy(out[headerSize:], image)
	copy(out[headerSize+len(image):], meta.overlay)
	return out, nil
}

func writeDOSHeader(out []byte, pages, lastPage, fixupCount, headerParas int, meta metadata) {
	binary.LittleEndian.PutUint16(out[0:2], dosMagic)
	binary.LittleEndian.PutUint16(out[2:4], clampUint16(lastPage))
	binary.LittleEndian.PutUint16(out[4:6], clampUint16(pages))
	binary.LittleEndian.PutUint16(out[6:8], clampUint16(fixupCount))
	binary.LittleEndian.PutUint16(out[8:10], clampUint16(headerParas))
	binary.LittleEndian.PutUint16(out[10:12], meta.minMemory)
	binary.LittleEndian.PutUint16(out[12:14], maxExtraMemory)
	binary.LittleEndian.PutUint16(out[14:16], meta.stackSeg)
	binary.LittleEndian.PutUint16(out[16:18], meta.stackPtr)
	binary.LittleEndian.PutUint16(out[20:22], meta.codePtr)
	binary.LittleEndian.PutUint16(out[22:24], meta.codeSeg)
	binary.LittleEndian.PutUint16(out[24:26], fixupTableStart)
}

func readMetadata(data []byte, head header) (metadata, error) {
	if len(data) < dosHeaderSize || binary.LittleEndian.Uint16(data[0:2]) != dosMagic {
		return metadata{}, ErrFormat
	}
	lastPage := int(binary.LittleEndian.Uint16(data[2:4]))
	pages := int(binary.LittleEndian.Uint16(data[4:6]))
	if pages == 0 {
		return metadata{}, ErrFormat
	}
	imageEnd := pages * pageSize
	if lastPage != 0 {
		imageEnd = (pages-1)*pageSize + lastPage
	}
	stubStart := head.offset + head.size + head.packedSize
	if imageEnd <= stubStart || imageEnd > len(data) {
		return metadata{}, ErrTruncated
	}

	pos := imageEnd - 1
	flags := data[pos]
	meta := metadata{
		stackSeg:  binary.LittleEndian.Uint16(data[14:16]),
		stackPtr:  binary.LittleEndian.Uint16(data[16:18]),
		codeSeg:   0,
		codePtr:   0,
		minMemory: 0,
		hasFixups: flags&flagNoFixups == 0,
		overlay:   data[imageEnd:],
	}
	var ok bool
	if flags&flagHasMin != 0 {
		meta.minMemory, pos, ok = readTrailerWord(data, stubStart, pos)
		if !ok {
			return metadata{}, ErrTruncated
		}
	}
	if flags&flagHasSP != 0 {
		meta.stackPtr, pos, ok = readTrailerWord(data, stubStart, pos)
		if !ok {
			return metadata{}, ErrTruncated
		}
	}
	if flags&flagHasSS != 0 {
		meta.stackSeg, pos, ok = readTrailerWord(data, stubStart, pos)
		if !ok {
			return metadata{}, ErrTruncated
		}
	}
	if head.method == methodLZMA {
		return readLZMAEntry(data, meta)
	}
	return readNRVEntry(data, stubStart, pos, flags, meta)
}

func readTrailerWord(data []byte, limit, pos int) (uint16, int, bool) {
	if pos-wordSize < limit {
		return 0, pos, false
	}
	pos -= wordSize
	return binary.LittleEndian.Uint16(data[pos : pos+wordSize]), pos, true
}

func readLZMAEntry(data []byte, meta metadata) (metadata, error) {
	if dosHeaderSize+wrapRecordSize > len(data) {
		return metadata{}, ErrTruncated
	}
	meta.codePtr = binary.LittleEndian.Uint16(data[dosHeaderSize : dosHeaderSize+2])
	meta.codeSeg = binary.LittleEndian.Uint16(data[dosHeaderSize+2 : dosHeaderSize+4])
	return meta, nil
}

func readNRVEntry(data []byte, stubStart, pos int, flags byte, meta metadata) (metadata, error) {
	if pos-jumpSize < stubStart {
		return metadata{}, ErrTruncated
	}
	pos -= jumpSize
	jump := data[pos : pos+jumpSize]
	if flags&flagFarJump != 0 {
		if jump[0] != farJump {
			return metadata{}, ErrFormat
		}
		meta.codePtr = binary.LittleEndian.Uint16(jump[1:3])
		meta.codeSeg = binary.LittleEndian.Uint16(jump[3:5])
		return meta, nil
	}
	if jump[0] != movAX || jump[3] != pushAX || jump[4] != farReturn {
		return metadata{}, ErrFormat
	}
	meta.codePtr = binary.LittleEndian.Uint16(jump[1:3])
	// When packing with --no-reloc and a non-zero code segment, UPX emits
	// "add bp, <seg>; push bp" immediately before "mov ax, <ip>; push ax; retf".
	if pos-addBPSize >= stubStart &&
		data[pos-1] == pushBP &&
		data[pos-addBPSize] == addBPOpcode &&
		data[pos-addBPSize+1] == addBPModRM {
		meta.codeSeg = binary.LittleEndian.Uint16(data[pos-addBPSize+2 : pos-1])
	}
	return meta, nil
}

func extractFixups(plain []byte) ([]byte, []fixup, error) {
	if len(plain) < footerSize {
		return nil, nil, ErrTruncated
	}
	blockSize := int(binary.LittleEndian.Uint16(plain[len(plain)-footerSize:]))
	if blockSize == 0 {
		return plain[:len(plain)-footerSize], nil, nil
	}
	if blockSize < fixupHeaderSize+footerSize || blockSize > len(plain) {
		return nil, nil, ErrFormat
	}
	imageEnd := len(plain) - blockSize
	block := plain[imageEnd : len(plain)-footerSize]
	fixups, err := decodeFixups(block)
	if err != nil {
		return nil, nil, err
	}
	return plain[:imageEnd], fixups, nil
}

func decodeFixups(block []byte) ([]fixup, error) {
	if len(block) < fixupHeaderSize {
		return nil, ErrTruncated
	}
	count := int(binary.LittleEndian.Uint16(block[0:2]))
	offset := binary.LittleEndian.Uint16(block[4:6])
	segment := binary.LittleEndian.Uint16(block[6:8])
	if count == 0 {
		return nil, nil
	}

	out := []fixup{{offset: offset, segment: segment}}
	pos := fixupHeaderSize
	for pos < len(block) {
		step := block[pos]
		pos++
		if step == skipMarker {
			if uint32(offset)+skipStride <= math.MaxUint16 {
				offset += skipStride
				continue
			}
			// A 16-bit carry signals an explicit (offset, segmentDelta) pair.
			if pos+wrapRecordSize > len(block) {
				break
			}
			offset = binary.LittleEndian.Uint16(block[pos : pos+2])
			segment += binary.LittleEndian.Uint16(block[pos+2 : pos+4])
			pos += wrapRecordSize
			out = append(out, fixup{offset: offset, segment: segment})
			continue
		}
		offset += uint16(step)
		out = append(out, fixup{offset: offset, segment: segment})
	}
	return out, nil
}

func clampUint16(value int) uint16 {
	if value < 0 {
		return 0
	}
	if value > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(value)
}
