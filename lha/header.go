package lha

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"strings"
	"time"

	"github.com/bengarrett/library/dostime"
)

const (
	level0 = 0
	level1 = 1
	level2 = 2
	level3 = 3

	minHeader   = 21 // minimum base header length
	level2Off   = 26 // level 2 extended header offset
	level3Off   = 32 // level 3 extended header offset
	extraBytes  = 2  // trailing checksum or size bytes
	ext32Tail   = 4  // trailing 32-bit next-header size
	maxExtSize  = 64 * 1024
	unixLen     = 4    // Unix timestamp field length
	methodOff   = 2    // method field offset
	methodLen   = 5    // method field length
	extCommon   = 0x00 // common extended header
	extFilename = 0x01 // filename extended header
	extDir      = 0x02 // directory path extended header
	extComment  = 0x3F // comment extended header
	extUnixTime = 0x54 // Unix timestamp extended header

	fmtEntry = "lha entry %s exceeds archive bounds: %w"
)

// readHeader probes the archive header at offset and dispatches to the matching level parser.
// It returns done as true when the end of the archive is reached.
func readHeader(r io.ReaderAt, offset, size int64) (*File, int64, bool, error) {
	if offset >= size {
		return nil, offset, true, nil
	}

	var probe [minHeader]byte
	n, err := r.ReadAt(probe[:], offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, offset, false, fmt.Errorf(format, "read header", err)
	}
	if n == 0 || probe[0] == 0 {
		return nil, offset, true, nil
	}
	if n < minHeader {
		return nil, offset, false, ErrFormat
	}

	method := string(probe[methodOff : methodOff+methodLen])
	if len(method) != methodLen || method[0] != '-' || method[4] != '-' {
		return nil, offset, false, ErrFormat
	}

	level := probe[20]
	switch level {
	case level0:
		file, next, err := readLevel0(r, offset, size, probe[:])
		return file, next, false, err
	case level1:
		file, next, err := readLevel1(r, offset, size, probe[:])
		return file, next, false, err
	case level2:
		file, next, err := readLevel2(r, offset, size)
		return file, next, false, err
	case level3:
		file, next, err := readLevel3(r, offset, size)
		return file, next, false, err
	default:
		return nil, offset, false, fmt.Errorf("unsupported header level %d: %w", level, ErrFormat)
	}
}

// readLevel0 parses an LHA level 0 file header.
func readLevel0(r io.ReaderAt, offset, size int64, probe []byte) (*File, int64, error) {
	length := int(probe[0])
	total := int64(length + extraBytes)
	if offset+total > size {
		return nil, offset, ErrFormat
	}

	b := make([]byte, total)
	_, err := r.ReadAt(b, offset)
	if err != nil {
		return nil, offset, fmt.Errorf(format, "read level 0", err)
	}

	compSize := binary.LittleEndian.Uint32(b[7:11])
	origSize := binary.LittleEndian.Uint32(b[11:15])
	dosTime := binary.LittleEndian.Uint16(b[15:17])
	dosDate := binary.LittleEndian.Uint16(b[17:19])

	nameLen := int(b[21])
	if 22+nameLen+2 > len(b) {
		return nil, offset, ErrFormat
	}
	name := cleanPath(string(b[22 : 22+nameLen]))
	crc := binary.LittleEndian.Uint16(b[22+nameLen : 24+nameLen])

	dataOffset := offset + total
	nextOffset := dataOffset + int64(compSize)
	if nextOffset > size {
		return nil, offset, fmt.Errorf(fmtEntry, name, ErrFormat)
	}

	method := Method(b[methodOff : methodOff+methodLen])
	return &File{
		Name:           name,
		Method:         method,
		CompressedSize: compSize,
		Size:           origSize,
		Modified:       dostime.Local(dosDate, dosTime),
		CRC:            crc,
		Level:          level0,
		HostOS:         Generic,
		IsDir:          method == LHD,
		Comment:        "",
		offset:         dataOffset,
		r:              r,
	}, nextOffset, nil
}

// readLevel1 parses an LHA level 1 file header and its extended headers.
func readLevel1(r io.ReaderAt, offset, size int64, probe []byte) (*File, int64, error) {
	baseLen := int64(int(probe[0]) + extraBytes)
	if offset+baseLen > size {
		return nil, offset, ErrFormat
	}

	b := make([]byte, baseLen)
	_, err := r.ReadAt(b, offset)
	if err != nil {
		return nil, offset, fmt.Errorf(format, "read level 1", err)
	}

	nameLen := int(b[21])
	if 22+nameLen+5 > len(b) {
		return nil, offset, ErrFormat
	}
	name := cleanPath(string(b[22 : 22+nameLen]))
	extSize := binary.LittleEndian.Uint16(b[len(b)-2:])

	extOffset := offset + baseLen
	extInfo, extBytes, err := headers(r, extOffset, size, extSize)
	if err != nil {
		return nil, offset, err
	}
	name = join(name, extInfo)

	skipSize := binary.LittleEndian.Uint32(b[7:11])
	if int64(skipSize) < extBytes {
		return nil, offset, fmt.Errorf(fmtEntry, name, ErrFormat)
	}
	compSize := skipSize - uint32(min(max(extBytes, 0), math.MaxUint32))
	dataOffset := extOffset + extBytes
	nextOffset := dataOffset + int64(compSize)
	if nextOffset > size {
		return nil, offset, fmt.Errorf(fmtEntry, name, ErrFormat)
	}

	mod := dostime.Local(binary.LittleEndian.Uint16(b[17:19]), binary.LittleEndian.Uint16(b[15:17]))
	if !extInfo.modified.IsZero() {
		mod = extInfo.modified
	}

	method := Method(b[methodOff : methodOff+methodLen])
	return &File{
		Name:           name,
		Method:         method,
		CompressedSize: compSize,
		Size:           binary.LittleEndian.Uint32(b[11:15]),
		Modified:       mod,
		CRC:            binary.LittleEndian.Uint16(b[22+nameLen : 24+nameLen]),
		Level:          level1,
		HostOS:         HostOS(b[24+nameLen]),
		IsDir:          method == LHD,
		Comment:        extInfo.comment,
		offset:         dataOffset,
		r:              r,
	}, nextOffset, nil
}

// join combines extended header directory and filename fields with name.
func join(name string, ext extHeader) string {
	if ext.name != "" {
		name = ext.name
	}
	if ext.dir != "" {
		name = path.Join(ext.dir, name)
	}
	return name
}

// readLevel2 parses an LHA level 2 file header and its extended headers.
func readLevel2(r io.ReaderAt, offset, size int64) (*File, int64, error) {
	if offset+level2Off > size {
		return nil, offset, ErrFormat
	}

	var raw [level2Off]byte
	_, err := r.ReadAt(raw[:], offset)
	if err != nil {
		return nil, offset, fmt.Errorf(format, "read level 2", err)
	}

	total := int64(binary.LittleEndian.Uint16(raw[0:2]))
	if total < level2Off || offset+total > size {
		return nil, offset, ErrFormat
	}

	method := Method(raw[methodOff : methodOff+methodLen])
	compSize := binary.LittleEndian.Uint32(raw[7:11])
	origSize := binary.LittleEndian.Uint32(raw[11:15])
	unixTime := binary.LittleEndian.Uint32(raw[15:19])
	crc := binary.LittleEndian.Uint16(raw[21:23])
	extSize := binary.LittleEndian.Uint16(raw[24:26])

	extInfo, _, err := headers(r, offset+level2Off, offset+total, extSize)
	if err != nil {
		return nil, offset, err
	}

	name := join("", extInfo)

	dataOffset := offset + total
	nextOffset := dataOffset + int64(compSize)
	if nextOffset > size {
		return nil, offset, fmt.Errorf(fmtEntry, name, ErrFormat)
	}

	mod := time.Unix(int64(unixTime), 0)
	return &File{
		Name:           name,
		Method:         method,
		CompressedSize: compSize,
		Size:           origSize,
		Modified:       mod,
		CRC:            crc,
		Level:          level2,
		HostOS:         HostOS(raw[23]),
		IsDir:          method == LHD,
		Comment:        extInfo.comment,
		offset:         dataOffset,
		r:              r,
	}, nextOffset, nil
}

// readLevel3 parses an LHA level 3 file header and its 32-bit extended headers.
func readLevel3(r io.ReaderAt, offset, size int64) (*File, int64, error) {
	if offset+level3Off > size {
		return nil, offset, ErrFormat
	}

	var raw [level3Off]byte
	_, err := r.ReadAt(raw[:], offset)
	if err != nil {
		return nil, offset, fmt.Errorf(format, "read level 3", err)
	}

	total := int64(binary.LittleEndian.Uint32(raw[24:28]))
	if total < level3Off || offset+total > size {
		return nil, offset, ErrFormat
	}

	method := Method(raw[methodOff : methodOff+methodLen])
	compSize := binary.LittleEndian.Uint32(raw[7:11])
	origSize := binary.LittleEndian.Uint32(raw[11:15])
	unixTime := binary.LittleEndian.Uint32(raw[15:19])
	crc := binary.LittleEndian.Uint16(raw[21:23])
	extSize := binary.LittleEndian.Uint32(raw[28:32])

	extInfo, err := headers32(r, offset+level3Off, offset+total, extSize)
	if err != nil {
		return nil, offset, err
	}

	name := join("", extInfo)
	dataOffset := offset + total
	nextOffset := dataOffset + int64(compSize)
	if nextOffset > size {
		return nil, offset, fmt.Errorf(fmtEntry, name, ErrFormat)
	}

	return &File{
		Name:           name,
		Method:         method,
		CompressedSize: compSize,
		Size:           origSize,
		Modified:       time.Unix(int64(unixTime), 0),
		CRC:            crc,
		Level:          level3,
		HostOS:         HostOS(raw[23]),
		IsDir:          method == LHD,
		Comment:        extInfo.comment,
		offset:         dataOffset,
		r:              r,
	}, nextOffset, nil
}

// headers32 reads chained 32-bit extended headers until a zero-length terminator is reached.
func headers32(r io.ReaderAt, offset, limit int64, size uint32) (extHeader, error) {
	var info extHeader
	var total int64
	length := int64(size)

	for length > 0 {
		if length < ext32Tail+1 || length > maxExtSize || offset+total+length > limit {
			return info, ErrFormat
		}
		buf := make([]byte, length)
		_, err := r.ReadAt(buf, offset+total)
		if err != nil {
			return info, fmt.Errorf(format, "read ext header", err)
		}
		total += length
		applyExt(&info, buf[0], buf[1:length-ext32Tail])
		length = int64(binary.LittleEndian.Uint32(buf[length-ext32Tail:]))
	}

	return info, nil
}

// applyExt records one extended header field into info.
func applyExt(info *extHeader, extType byte, payload []byte) {
	switch extType {
	case extCommon:
	case extFilename:
		info.name = cleanPath(string(payload))
	case extDir:
		info.dir = cleanPath(string(payload))
	case extComment:
		info.comment = string(payload)
	case extUnixTime:
		if len(payload) >= unixLen {
			info.modified = time.Unix(int64(binary.LittleEndian.Uint32(payload[:4])), 0)
		}
	}
}

// extHeader stores metadata parsed from chained extended headers.
type extHeader struct {
	name     string    // filename override from extended header
	dir      string    // directory path from extended header
	comment  string    // comment text from extended header
	modified time.Time // Unix modification timestamp, if present
}

// headers reads chained extended headers until a zero-length terminator is reached.
func headers(r io.ReaderAt, offset, limit int64, size uint16) (extHeader, int64, error) {
	var info extHeader
	var total int64
	length := int64(size)

	for length > 0 {
		if length < 3 || offset+total+length > limit {
			return info, total, ErrFormat
		}
		buf := make([]byte, length)
		_, err := r.ReadAt(buf, offset+total)
		if err != nil {
			return info, total, fmt.Errorf(format, "read ext header", err)
		}
		total += length
		applyExt(&info, buf[0], buf[1:length-2])
		length = int64(binary.LittleEndian.Uint16(buf[length-2:]))
	}

	return info, total, nil
}

// cleanPath normalizes LHA path separators to forward slashes and trims outer slashes.
func cleanPath(s string) string {
	s = strings.ReplaceAll(s, "\xff", "/")
	s = strings.ReplaceAll(s, "\\", "/")
	return strings.Trim(s, "/")
}
