package upx

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"math"

	"github.com/bengarrett/library/internal/pe"
)

const (
	hintSize           = 2
	nameKind           = 1
	ordinalKind        = 0xFF
	relocEscape        = 0xF0
	relocAlign         = 4
	relocBias          = 4
	maxImageSize       = 64 << 20
	stubSkipBytes      = 4 // "b9 <count:4>" match count inside 0x26 unfilter stub
	stubCountSize      = 4
	metaMinSize        = 8
	metaRelocSize      = 12
	minPEHeaderVersion = 11 // UPX < 1.07 (ver <= 10) omits the original PE header
	dwordSize          = 4
	shortSize          = 2
	halfShift          = 16
	pageShift          = 12
	stubFilterSig      = "\x8A\x07\x47\x2C\xE8\x3C\x01"
)

type layout struct {
	file    pe.File
	baseVA  int
	stubSec pe.Section
	impRVA  int
	expDir  pe.Directory
	lastEnd int
}

type metadataBlock struct {
	hdrOffset   int
	importOff   int
	relocOff    int
	relocMethod byte
}

func unpackPE(data []byte, head header) ([]byte, error) {
	info, err := parseLayout(data)
	if err != nil {
		return nil, err
	}
	if head.plainSize > maxImageSize {
		return nil, ErrTruncated
	}
	start, packed, err := locatePEPayload(data, head, info.stubSec.RawOffset)
	if err != nil {
		return nil, err
	}
	plain, err := inflate(packed, head)
	if err != nil {
		return nil, err
	}
	if adler32.Checksum(plain) != head.plainChecksum {
		return nil, ErrFormat
	}
	limit := findFilterLimit(data, info, start+head.packedSize)
	err = unfilter(plain, head.filter, head.filterTag, head.format, limit)
	if err != nil {
		return nil, err
	}
	return rebuildPE(data, info, plain, head.version)
}

func locatePEPayload(data []byte, head header, stubOffset int) (int, []byte, error) {
	candidates := [2]int{stubOffset, head.offset + head.size}
	inBounds := false
	for _, start := range candidates {
		end := start + head.packedSize
		if start < 0 || end < start || end > len(data) {
			continue
		}
		inBounds = true
		packed := data[start:end]
		if adler32.Checksum(packed) == head.packedChecksum {
			return start, packed, nil
		}
	}
	if !inBounds {
		return 0, nil, ErrTruncated
	}
	return 0, nil, ErrFormat
}

func parseLayout(data []byte) (layout, error) {
	var zero layout
	file, err := pe.Parse(data)
	if err != nil {
		return zero, ErrFormat
	}
	sec0, ok0 := file.FindSection("UPX0")
	sec1, ok1 := file.FindSection("UPX1")
	if !ok0 || !ok1 {
		return zero, ErrFormat
	}
	expDir, _ := file.Directory(data, pe.ExportDir)
	impDir, _ := file.Directory(data, pe.ImportDir)
	return layout{
		file:    file,
		baseVA:  sec0.VirtualAddr,
		stubSec: sec1,
		impRVA:  impDir.RVA,
		expDir:  expDir,
		lastEnd: file.LastRawEnd(),
	}, nil
}

// findFilterLimit extracts the exact match count embedded before the unfilter
// loop in UPX's Win32 PE stub, falling back to restoring all matches.
func findFilterLimit(data []byte, info layout, stubStart int) int {
	stubEnd := info.stubSec.RawOffset + info.stubSec.RawSize
	if stubStart < 0 || stubEnd > len(data) || stubStart >= stubEnd {
		return math.MaxInt
	}
	stub := data[stubStart:stubEnd]
	pos := bytes.Index(stub, []byte(stubFilterSig))
	if pos < stubSkipBytes+1 || stub[pos-stubSkipBytes-1] != 0xB9 {
		return math.MaxInt
	}
	return int(binary.LittleEndian.Uint32(stub[pos-stubCountSize : pos]))
}

func rebuildPE(data []byte, info layout, plain []byte, version byte) ([]byte, error) {
	meta, hdr, err := readMetaBlock(plain, version)
	if err != nil {
		return nil, err
	}
	err = restoreImports(data, info, plain, hdr, meta.importOff)
	if err != nil {
		return nil, err
	}
	restoreExports(data, info, plain, hdr)
	var relocData []byte
	if meta.relocOff > 0 {
		basePos := pe.OptionalOffset + pe.ImageBaseOffset
		imageBase := binary.LittleEndian.Uint32(hdr[basePos : basePos+dwordSize])
		relocData, err = restoreRelocs(info.baseVA, imageBase, plain, meta.relocOff)
		if err != nil {
			return nil, err
		}
	}
	overlay := data[min(info.lastEnd, len(data)):]
	return assemblePE(data[:info.file.Offset], info.baseVA, hdr, plain, relocData, overlay)
}

func readMetaBlock(plain []byte, version byte) (metadataBlock, []byte, error) {
	var zero metadataBlock
	if len(plain) < dwordSize+pe.OptionalOffset {
		return zero, nil, ErrTruncated
	}
	hdrOff := int(binary.LittleEndian.Uint32(plain[len(plain)-dwordSize:]))
	if hdrOff < 0 || hdrOff+pe.OptionalOffset > len(plain)-dwordSize {
		return zero, nil, missingHeaderErr(version)
	}
	if binary.LittleEndian.Uint32(plain[hdrOff:hdrOff+pe.SignatureSize]) != pe.Magic {
		return zero, nil, missingHeaderErr(version)
	}
	count := int(binary.LittleEndian.Uint16(plain[hdrOff+6 : hdrOff+8]))
	optSize := int(binary.LittleEndian.Uint16(plain[hdrOff+20 : hdrOff+22]))
	hdrLen := pe.OptionalOffset + optSize + count*pe.SectionSize
	if count <= 0 || count > pe.MaxSections || hdrOff+hdrLen > len(plain)-dwordSize {
		return zero, nil, ErrFormat
	}
	hdr := bytes.Clone(plain[hdrOff : hdrOff+hdrLen])
	tail := plain[hdrOff+hdrLen : len(plain)-dwordSize]
	if len(tail) < metaMinSize {
		return zero, nil, ErrFormat
	}
	meta := metadataBlock{
		hdrOffset:   hdrOff,
		importOff:   int(binary.LittleEndian.Uint32(tail[0:4])),
		relocOff:    0,
		relocMethod: 0,
	}
	if len(tail) >= metaRelocSize {
		meta.relocOff = int(binary.LittleEndian.Uint32(tail[8:12]))
		if len(tail) > metaRelocSize {
			meta.relocMethod = tail[metaRelocSize]
		}
	}
	return meta, hdr, nil
}

func missingHeaderErr(version byte) error {
	if version < minPEHeaderVersion {
		return fmt.Errorf("%w: early releases for win32 did not save the original header", ErrUnsupported)
	}
	return ErrFormat
}

func restoreImports(data []byte, info layout, plain, hdr []byte, importOff int) error {
	if importOff <= 0 || importOff >= len(plain) {
		return nil
	}
	dirOff := pe.OptionalOffset + pe.DirectoryOffset + pe.ImportDir*pe.DirectorySize
	if dirOff+pe.DirectorySize > len(hdr) {
		return nil
	}
	origImpRVA := int(binary.LittleEndian.Uint32(hdr[dirOff : dirOff+dwordSize]))
	if origImpRVA == 0 {
		return nil
	}
	descBase := origImpRVA - info.baseVA
	if descBase < 0 || descBase >= len(plain) {
		return ErrFormat
	}
	pos := importOff
	for index := 0; pos+metaMinSize <= len(plain); index++ {
		nameOff := int(binary.LittleEndian.Uint32(plain[pos : pos+dwordSize]))
		if nameOff == 0 {
			return nil
		}
		iatOff := int(binary.LittleEndian.Uint32(plain[pos+dwordSize : pos+metaMinSize]))
		pos += metaMinSize

		descOff := descBase + index*pe.ImportDescSize
		if descOff+pe.ImportDescSize > len(plain) {
			return ErrFormat
		}
		dllName, ok := info.file.ReadCString(data, info.impRVA+nameOff)
		if !ok {
			return ErrFormat
		}
		nameRVA := int(binary.LittleEndian.Uint32(plain[descOff+pe.ImportNameOffset : descOff+pe.ImportNameOffset+dwordSize]))
		writeCString(plain, nameRVA-info.baseVA, dllName)
		iatRVA := clampUint32(info.baseVA + iatOff)
		binary.LittleEndian.PutUint32(plain[descOff+pe.ImportIATOffset:descOff+pe.ImportIATOffset+dwordSize], iatRVA)

		var err error
		pos, err = restoreImportEntries(plain, info.baseVA, iatOff, pos)
		if err != nil {
			return err
		}
	}
	return nil
}

func restoreImportEntries(plain []byte, baseVA, iatOff, pos int) (int, error) {
	for slot := 0; pos < len(plain); slot++ {
		kind := plain[pos]
		pos++
		if kind == 0 {
			return pos, nil
		}
		switch kind {
		case nameKind:
			end := bytes.IndexByte(plain[pos:], 0)
			if end < 0 {
				return pos, ErrTruncated
			}
			name := plain[pos : pos+end+1]
			pos += end + 1
			thunkOff := iatOff + slot*dwordSize
			if thunkOff+dwordSize > len(plain) {
				return pos, ErrFormat
			}
			hintRVA := binary.LittleEndian.Uint32(plain[thunkOff : thunkOff+dwordSize])
			if hintRVA != 0 && hintRVA&pe.OrdinalFlag == 0 {
				writeCString(plain, int(hintRVA)-baseVA+hintSize, name)
			}
		case ordinalKind:
			if pos+shortSize > len(plain) {
				return pos, ErrTruncated
			}
			pos += shortSize
		default:
			return pos, ErrFormat
		}
	}
	return pos, ErrTruncated
}

func writeCString(dst []byte, offset int, text []byte) {
	if offset < 0 || offset+len(text) > len(dst) {
		return
	}
	copy(dst[offset:], text)
}

func restoreExports(data []byte, info layout, plain, hdr []byte) {
	if info.expDir.RVA == 0 || info.expDir.Size < pe.ExportDirSize {
		return
	}
	dirOff := pe.OptionalOffset + pe.DirectoryOffset + pe.ExportDir*pe.DirectorySize
	if dirOff+pe.DirectorySize > len(hdr) {
		return
	}
	origRVA := int(binary.LittleEndian.Uint32(hdr[dirOff : dirOff+dwordSize]))
	origSize := int(binary.LittleEndian.Uint32(hdr[dirOff+dwordSize : dirOff+pe.DirectorySize]))
	if origRVA == 0 || origSize < pe.ExportDirSize || origRVA == info.expDir.RVA {
		return
	}
	src := info.file.SliceRVA(data, info.expDir.RVA, origSize)
	dstOff := origRVA - info.baseVA
	if src == nil || dstOff < 0 || dstOff+origSize > len(plain) {
		return
	}
	dst := plain[dstOff : dstOff+origSize]
	copy(dst, src)

	delta := origRVA - info.expDir.RVA
	shiftRVA := func(pos int) int {
		val := int(binary.LittleEndian.Uint32(dst[pos : pos+dwordSize]))
		shifted := val + delta
		binary.LittleEndian.PutUint32(dst[pos:pos+dwordSize], clampUint32(shifted))
		return shifted
	}
	shiftRVA(pe.ExportNameOffset)
	shiftRVA(pe.ExportFuncsOffset)
	namesRVA := shiftRVA(pe.ExportNamesOffset)
	shiftRVA(pe.ExportOrdinalsOffset)

	numNames := int(binary.LittleEndian.Uint32(dst[pe.ExportNameCountOff : pe.ExportNameCountOff+dwordSize]))
	shiftExportTable(dst, namesRVA-origRVA, numNames, 0, 0, shiftRVA)

	// Shift any forwarder entries pointing back into the export directory.
	numFuncs := int(binary.LittleEndian.Uint32(dst[pe.ExportFuncCountOff : pe.ExportFuncCountOff+dwordSize]))
	funcsRVA := int(binary.LittleEndian.Uint32(dst[pe.ExportFuncsOffset : pe.ExportFuncsOffset+dwordSize]))
	shiftExportTable(dst, funcsRVA-origRVA, numFuncs, info.expDir.RVA, info.expDir.RVA+info.expDir.Size, shiftRVA)
}

func shiftExportTable(dst []byte, tableOff, count, lowBound, highBound int, shift func(int) int) {
	for i := range count {
		pos := tableOff + i*dwordSize
		if pos < 0 || pos+dwordSize > len(dst) {
			return
		}
		if highBound > lowBound {
			val := int(binary.LittleEndian.Uint32(dst[pos : pos+dwordSize]))
			if val < lowBound || val >= highBound {
				continue
			}
		}
		shift(pos)
	}
}

func restoreRelocs(baseVA int, imageBase uint32, plain []byte, relocOff int) ([]byte, error) {
	if relocOff <= 0 || relocOff >= len(plain) {
		return nil, ErrFormat
	}
	deltaBase := imageBase + clampUint32(baseVA)
	offset := -relocBias
	pos := relocOff
	var rvas []uint32
	for pos < len(plain) {
		step := plain[pos]
		pos++
		if step == 0 {
			break
		}
		delta := int(step)
		if step >= relocEscape {
			if pos+shortSize > len(plain) {
				return nil, ErrTruncated
			}
			low := int(binary.LittleEndian.Uint16(plain[pos : pos+shortSize]))
			pos += shortSize
			delta = int(step-relocEscape)<<halfShift | low
		}
		offset += delta
		if offset < 0 || offset+dwordSize > len(plain) {
			return nil, ErrFormat
		}
		// UPX subtracts imageBase+baseVA and byte-swaps relocated 32-bit slots.
		value := binary.BigEndian.Uint32(plain[offset:offset+dwordSize]) + deltaBase
		binary.LittleEndian.PutUint32(plain[offset:offset+dwordSize], value)
		rvas = append(rvas, clampUint32(baseVA+offset))
	}
	return encodeRelocTable(rvas), nil
}

func encodeRelocTable(rvas []uint32) []byte {
	var out []byte
	for i := 0; i < len(rvas); {
		page := rvas[i] &^ pe.RelocPageMask
		j := i
		for j < len(rvas) && (rvas[j]&^pe.RelocPageMask) == page {
			j++
		}
		count := j - i
		blockSize := pe.RelocHeaderSize + count*shortSize
		if blockSize%relocAlign != 0 {
			blockSize += shortSize
		}
		var hdr [pe.RelocHeaderSize]byte
		binary.LittleEndian.PutUint32(hdr[0:4], page)
		binary.LittleEndian.PutUint32(hdr[4:8], clampUint32(blockSize))
		out = append(out, hdr[:]...)
		for k := i; k < j; k++ {
			entry := uint16(pe.RelocHighLow<<pageShift) | uint16(rvas[k]&pe.RelocPageMask)
			var buf [shortSize]byte
			binary.LittleEndian.PutUint16(buf[:], entry)
			out = append(out, buf[:]...)
		}
		if blockSize > pe.RelocHeaderSize+count*shortSize {
			out = append(out, 0, 0)
		}
		i = j
	}
	return out
}

func assemblePE(stub []byte, baseVA int, hdr, plain, relocData, overlay []byte) ([]byte, error) {
	opt := pe.OptionalOffset
	hdrSize := int(binary.LittleEndian.Uint32(hdr[opt+pe.HeaderSizeOffset : opt+pe.HeaderSizeOffset+dwordSize]))
	secCount := int(binary.LittleEndian.Uint16(hdr[6:8]))
	optSize := int(binary.LittleEndian.Uint16(hdr[20:22]))
	secBase := pe.OptionalOffset + optSize

	if len(relocData) > 0 && opt+pe.DirectoryOffset+(pe.RelocDir+1)*pe.DirectorySize <= len(hdr) {
		dir := opt + pe.DirectoryOffset + pe.RelocDir*pe.DirectorySize
		binary.LittleEndian.PutUint32(hdr[dir+dwordSize:dir+pe.DirectorySize], clampUint32(len(relocData)))
	}

	rawSize := hdrSize
	for i := range secCount {
		entry := hdr[secBase+i*pe.SectionSize:]
		size := int(binary.LittleEndian.Uint32(entry[pe.SectionRawSizeOffset : pe.SectionRawSizeOffset+dwordSize]))
		ptr := int(binary.LittleEndian.Uint32(entry[pe.SectionRawPtrOffset : pe.SectionRawPtrOffset+dwordSize]))
		if size > 0 && ptr+size > rawSize {
			rawSize = ptr + size
		}
	}
	if len(stub)+len(hdr) > hdrSize || rawSize+len(overlay) > maxImageSize {
		return nil, ErrFormat
	}

	out := make([]byte, rawSize+len(overlay))
	copy(out, stub)
	copy(out[len(stub):], hdr)
	for i := range secCount {
		entry := hdr[secBase+i*pe.SectionSize:]
		name := string(bytes.TrimRight(entry[:8], "\x00"))
		va := int(binary.LittleEndian.Uint32(entry[pe.SectionVAOffset : pe.SectionVAOffset+dwordSize]))
		size := int(binary.LittleEndian.Uint32(entry[pe.SectionRawSizeOffset : pe.SectionRawSizeOffset+dwordSize]))
		ptr := int(binary.LittleEndian.Uint32(entry[pe.SectionRawPtrOffset : pe.SectionRawPtrOffset+dwordSize]))
		if size == 0 {
			continue
		}
		if name == ".reloc" && len(relocData) > 0 {
			copy(out[ptr:ptr+size], relocData)
			continue
		}
		off := va - baseVA
		if off >= 0 && off < len(plain) {
			copyLen := min(size, len(plain)-off)
			copy(out[ptr:ptr+copyLen], plain[off:off+copyLen])
		}
	}
	copy(out[rawSize:], overlay)
	return out, nil
}

func clampUint32(value int) uint32 {
	if value < 0 {
		return 0
	}
	if value > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(value)
}
