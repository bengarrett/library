// Package scrunch decompresses MS-DOS .COM executables packed with Graeme W.
// McRae's SCRNCH (Run-Mode .COM format).
//
// Format reference:
//   - [Archive Team]
//   - [Hans Wennborg] (historical notes on SCRNCH and PKZIP Reduce)
//
// [Archive Team]: https://fileformats.archiveteam.org/wiki/SCRNCH
// [Hans Wennborg]: https://www.hanshq.net/zip2.html
package scrunch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

var (
	ErrFormat      = errors.New("scrunch: invalid executable")
	ErrTruncated   = errors.New("scrunch: truncated data")
	ErrChecksum    = errors.New("scrunch: checksum mismatch")
	ErrUnsupported = errors.New("scrunch: unsupported variant")
)

const (
	magicJump0   = 0xEB
	magicJump1   = 0x13
	minMagicSize = 8
	tagPrefix    = "sC"
	tagSuffix    = 'f'
	tagRunCOM    = "sCef"
	variantLo    = 0xFE
	variantHi    = 0x02

	tableStart     = 0x5A
	tableBytes     = 129 // 257 packed 4-bit code lengths (symbols 0..255 + escape 256)
	symbolCount    = 257
	escapeSymbol   = 256
	numLengths     = 16
	fullKraftSum   = 1 << numLengths
	nibbleShift    = 4
	nibbleMask     = 0x0F
	highBitShift   = 7
	comBaseAddress = 0x0100
	nameOffset     = 0x08
	nameFieldSize  = 13 // 8.3 DOS filename plus NUL terminator
	escapeIndexOff = 0x150
	endAddrOff     = 0x15B
	outSizeOff     = 0x18F
	checksumOff    = 0x19A
	streamStart    = 0x1FF
	minFileSize    = streamStart + 1
	minMatchLen    = 2
	wordSize       = 2
)

type header struct {
	escapeIndex int
	outSize     int
	checksum    uint16
}

type huffTable struct {
	symbols     [symbolCount]int
	counts      [numLengths]int
	escapeIndex int
}

type bitReader struct {
	data    []byte
	pos     int
	current byte
}

// IsEXE reports whether data appears to be a supported SCRNCH Run-Mode .COM
// executable.
func IsEXE(data []byte) bool {
	head, err := parseHeader(data)
	if err != nil {
		return false
	}
	table, err := buildTable(data)
	if err != nil {
		return false
	}
	return table.escapeIndex == head.escapeIndex
}

// Name returns the original DOS filename embedded in a SCRNCH Run-Mode .COM
// header.
func Name(data []byte) (string, error) {
	_, err := parseHeader(data)
	if err != nil {
		return "", err
	}
	field := data[nameOffset : nameOffset+nameFieldSize]
	name, _, ok := bytes.Cut(field, []byte{0})
	if !ok {
		return "", ErrFormat
	}
	return string(name), nil
}

// Open reads and decompresses the named SCRNCH executable.
func Open(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("scrunch: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()
	return Read(f)
}

// Read reads and decompresses a SCRNCH executable from r.
func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("scrunch: %w", err)
	}
	return Decompress(data)
}

// Decompress unpacks a SCRNCH Run-Mode .COM executable back into a standard
// DOS .COM file.
func Decompress(data []byte) ([]byte, error) {
	head, err := parseHeader(data)
	if err != nil {
		return nil, err
	}
	table, err := buildTable(data)
	if err != nil {
		return nil, err
	}
	if table.escapeIndex != head.escapeIndex {
		return nil, ErrFormat
	}
	out, err := decompressStream(data, head.outSize, table)
	if err != nil {
		return nil, err
	}
	if checksum16(out) != head.checksum {
		return nil, ErrChecksum
	}
	return out, nil
}

func parseHeader(data []byte) (header, error) {
	var zero header
	if len(data) < minMagicSize {
		return zero, ErrFormat
	}
	tag := string(data[2:6])
	if data[0] != magicJump0 || data[1] != magicJump1 {
		return zero, ErrFormat
	}
	if tag[0:2] != tagPrefix || tag[3] != tagSuffix {
		return zero, ErrFormat
	}
	if tag != tagRunCOM || data[6] != variantLo || data[7] != variantHi {
		return zero, ErrUnsupported
	}
	if len(data) < minFileSize {
		return zero, ErrTruncated
	}
	escapeIndex := int(binary.LittleEndian.Uint16(data[escapeIndexOff : escapeIndexOff+wordSize]))
	endAddr := int(binary.LittleEndian.Uint16(data[endAddrOff : endAddrOff+wordSize]))
	outSize := int(binary.LittleEndian.Uint16(data[outSizeOff : outSizeOff+wordSize]))
	checksum := binary.LittleEndian.Uint16(data[checksumOff : checksumOff+wordSize])
	if outSize <= 0 || endAddr != comBaseAddress+outSize {
		return zero, ErrFormat
	}
	return header{
		escapeIndex: escapeIndex,
		outSize:     outSize,
		checksum:    checksum,
	}, nil
}

func buildTable(data []byte) (huffTable, error) {
	var table huffTable
	if len(data) < tableStart+tableBytes {
		return table, ErrTruncated
	}
	var lengths [symbolCount]byte
	raw := data[tableStart : tableStart+tableBytes]
	for sym := range symbolCount {
		packed := raw[sym>>1]
		if sym&1 == 0 {
			lengths[sym] = packed >> nibbleShift
		} else {
			lengths[sym] = packed & nibbleMask
		}
	}
	pos := 0
	kraft := 0
	for length := range numLengths {
		count := 0
		for sym := range symbolCount {
			if int(lengths[sym]) != length {
				continue
			}
			if sym == escapeSymbol {
				table.escapeIndex = pos
			}
			table.symbols[pos] = sym
			pos++
			count++
		}
		table.counts[length] = count
		kraft += count << (numLengths - 1 - length)
	}
	if kraft != fullKraftSum || pos != symbolCount {
		return table, ErrFormat
	}
	return table, nil
}

func decompressStream(data []byte, outSize int, table huffTable) ([]byte, error) {
	bits := bitReader{
		data:    data,
		pos:     streamStart + 1,
		current: data[streamStart],
	}
	out := make([]byte, 0, outSize)
	for len(out) < outSize {
		sym, err := decodeSymbol(&bits, table)
		if err != nil {
			return nil, err
		}
		if sym != escapeSymbol {
			if sym < 0 || sym > escapeSymbol-1 {
				return nil, ErrFormat
			}
			out = append(out, byte(sym))
			continue
		}
		out, err = copyMatch(&bits, out, outSize)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func copyMatch(bits *bitReader, out []byte, outSize int) ([]byte, error) {
	length, err := bits.readNumber(minMatchLen)
	if err != nil {
		return nil, err
	}
	matchLen := int(length)
	if matchLen <= 0 || len(out)+matchLen > outSize {
		return nil, ErrFormat
	}
	distance, err := bits.readNumber(length)
	if err != nil {
		return nil, err
	}
	matchDist := int(distance)
	if matchDist <= 0 || matchDist > len(out) {
		return nil, ErrFormat
	}
	for range matchLen {
		out = append(out, out[len(out)-matchDist])
	}
	return out, nil
}

func decodeSymbol(bits *bitReader, table huffTable) (int, error) {
	index := 0
	base := 0
	span := 1
	level := 0
	count := table.counts[0]
	for {
		bit, err := bits.read()
		if err != nil {
			return 0, err
		}
		if bit != 0 {
			index += span
		}
		for index >= count {
			index -= count
			base += count
			level++
			if level >= numLengths {
				return 0, ErrFormat
			}
			count = table.counts[level]
			index <<= 1
			span <<= 1
		}
		span >>= 1
		if span == 0 {
			break
		}
	}
	slot := base + index
	if slot < 0 || slot >= symbolCount {
		return 0, ErrFormat
	}
	return table.symbols[slot], nil
}

func (r *bitReader) read() (byte, error) {
	carry := r.current >> highBitShift
	r.current <<= 1
	if r.current == 0 {
		if r.pos >= len(r.data) {
			return 0, ErrTruncated
		}
		r.current = r.data[r.pos]
		r.pos++
		carry = r.current >> highBitShift
		r.current = (r.current << 1) | 1
	}
	return carry, nil
}

// readNumber decodes SCRNCH's variable-length match length and distance value.
func (r *bitReader) readNumber(start uint16) (uint16, error) {
	value := start
	step := uint16(minMatchLen)
	for {
		bit, err := r.read()
		if err != nil {
			return 0, err
		}
		if bit == 0 {
			break
		}
		step <<= 1
		if step == 0 {
			return 0, ErrFormat
		}
		value += step
		step <<= 1
		if step == 0 {
			return 0, ErrFormat
		}
	}
	for step != 0 {
		bit, err := r.read()
		if err != nil {
			return 0, err
		}
		if bit != 0 {
			value += step
		}
		step >>= 1
	}
	return value, nil
}

func checksum16(data []byte) uint16 {
	var sum uint16
	for _, b := range data {
		sum += uint16(b)
	}
	return sum
}
