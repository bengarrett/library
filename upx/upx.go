// Package upx decompresses MS-DOS executables (.COM, .SYS, and .EXE) and
// 32-bit Windows PE executables/DLLs packed with UPX (Ultimate Packer for
// eXecutables).
//
// Format reference:
//   - [Archive Team]
//   - [UPX Source] (packhead.cpp, p_com.cpp, p_exe.cpp, pefile.cpp, compress_lzma.cpp)
//
// [Archive Team]: https://fileformats.archiveteam.org/wiki/UPX
// [UPX Source]: https://github.com/upx/upx
package upx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"os"

	"github.com/bengarrett/library/internal/lzma"
	"github.com/bengarrett/library/internal/nrv"
)

var (
	ErrFormat      = errors.New("upx: invalid executable")
	ErrTruncated   = errors.New("upx: truncated data")
	ErrUnsupported = errors.New("upx: unsupported variant")
)

const (
	magicText       = "UPX!"
	magicSize       = 4
	minVersion      = 4
	checksumModulus = 251
	smallHeaderSize = 22 // DOS .COM and .SYS header length
	exeHeaderSize   = 27 // DOS .EXE header length
	peHeaderSize    = 32 // Win32 PE header length
	minHeaderProbe  = 20

	formatCOM     = 1
	formatSYS     = 2
	formatEXE     = 3
	formatWin32PE = 9

	// UPX compression method identifiers for UCL/NRV (revisions B, D, E with
	// 8-, 16-, or 32-bit buffers) and LZMA.
	methodB32  = 2
	methodB8   = 3
	methodB16  = 4
	methodD32  = 5
	methodD8   = 6
	methodD16  = 7
	methodE32  = 8
	methodE8   = 9
	methodE16  = 10
	methodLZMA = 14

	maxOutput  = 16 << 20
	scanWindow = 4096 // maximum distance to search for the UPX! header
	byteShift  = 8
	wordShift  = 16
)

type header struct {
	offset         int
	size           int
	version        byte
	format         byte
	method         byte
	level          byte
	plainChecksum  uint32
	packedChecksum uint32
	plainSize      int
	packedSize     int
	fileSize       int
	filter         byte
	filterTag      byte
	mru            byte
	validSum       bool
}

// IsEXE reports whether data appears to be a supported UPX-packed DOS
// executable (.COM, .SYS, or .EXE) or Win32 PE executable/DLL.
func IsEXE(data []byte) bool {
	head, err := findHeader(data)
	if err != nil {
		return false
	}
	return supportedMethod(head.method) && supportedFilter(head.filter, head.format)
}

// Open reads and decompresses the named UPX-packed DOS executable.
func Open(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("upx: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()
	return Read(f)
}

// Read reads and decompresses a UPX-packed DOS executable from r.
func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("upx: %w", err)
	}
	return Decompress(data)
}

// Decompress unpacks a UPX-packed DOS executable or Win32 PE executable/DLL
// back into a standard runnable file.
func Decompress(data []byte) ([]byte, error) {
	head, err := findHeader(data)
	if err != nil {
		return nil, err
	}
	if head.version < minVersion || !supportedMethod(head.method) {
		return nil, ErrUnsupported
	}
	if head.format == formatWin32PE {
		return unpackPE(data, head)
	}
	start := head.offset + head.size
	end := start + head.packedSize
	if end < start || end > len(data) {
		return nil, ErrTruncated
	}
	packed := data[start:end]
	if adler32.Checksum(packed) != head.packedChecksum {
		return nil, ErrFormat
	}
	plain, err := inflate(packed, head)
	if err != nil {
		return nil, err
	}
	if adler32.Checksum(plain) != head.plainChecksum {
		return nil, ErrFormat
	}
	err = unfilter(plain, head.filter, head.filterTag, head.format, len(plain))
	if err != nil {
		return nil, err
	}
	if head.format == formatEXE {
		return rebuildEXE(data, head, plain)
	}
	return plain, nil
}

func findHeader(data []byte) (header, error) {
	limit := min(len(data), scanWindow)
	search := data[:limit]
	for {
		index := bytes.LastIndex(search, []byte(magicText))
		if index < 0 {
			var zero header
			return zero, ErrFormat
		}
		head, ok := parseHeader(data, index)
		if ok {
			return head, nil
		}
		search = search[:index]
	}
}

func parseHeader(data []byte, offset int) (header, bool) {
	var zero header
	if offset+minHeaderProbe > len(data) {
		return zero, false
	}
	raw := data[offset:]
	format := raw[5]
	head := zero
	head.offset = offset
	head.version = raw[4]
	head.format = format
	head.method = raw[6]
	head.level = raw[7]
	head.plainChecksum = binary.LittleEndian.Uint32(raw[8:12])
	head.packedChecksum = binary.LittleEndian.Uint32(raw[12:16])
	switch format {
	case formatCOM, formatSYS:
		return fillSmallHeader(head, raw)
	case formatEXE:
		return fillEXEHeader(head, raw)
	case formatWin32PE:
		return fillPEHeader(head, raw)
	default:
		return zero, false
	}
}

func fillSmallHeader(head header, raw []byte) (header, bool) {
	if len(raw) < smallHeaderSize {
		var zero header
		return zero, false
	}
	head.size = smallHeaderSize
	head.plainSize = int(binary.LittleEndian.Uint16(raw[16:18]))
	head.packedSize = int(binary.LittleEndian.Uint16(raw[18:20]))
	head.fileSize = head.plainSize
	head.filter = raw[20]
	head.validSum = validChecksum(raw[:smallHeaderSize])
	return finishHeader(head)
}

func fillEXEHeader(head header, raw []byte) (header, bool) {
	if len(raw) < exeHeaderSize {
		var zero header
		return zero, false
	}
	head.size = exeHeaderSize
	head.plainSize = readUint24(raw[16:19])
	head.packedSize = readUint24(raw[19:22])
	head.fileSize = readUint24(raw[22:25])
	head.filter = raw[25]
	head.validSum = validChecksum(raw[:exeHeaderSize])
	return finishHeader(head)
}

func fillPEHeader(head header, raw []byte) (header, bool) {
	if len(raw) < peHeaderSize {
		var zero header
		return zero, false
	}
	head.size = peHeaderSize
	head.plainSize = int(binary.LittleEndian.Uint32(raw[16:20]))
	head.packedSize = int(binary.LittleEndian.Uint32(raw[20:24]))
	head.fileSize = int(binary.LittleEndian.Uint32(raw[24:28]))
	head.filter = raw[28]
	head.filterTag = raw[29]
	head.mru = raw[30]
	head.validSum = validChecksum(raw[:peHeaderSize])
	return finishHeader(head)
}

func finishHeader(head header) (header, bool) {
	if !head.validSum || head.plainSize <= 0 || head.packedSize <= 0 || head.plainSize > maxOutput {
		var zero header
		return zero, false
	}
	return head, true
}

func validChecksum(raw []byte) bool {
	var sum int
	for _, value := range raw[magicSize : len(raw)-1] {
		sum += int(value)
	}
	return byte(sum%checksumModulus) == raw[len(raw)-1]
}

func readUint24(raw []byte) int {
	return int(raw[0]) | int(raw[1])<<byteShift | int(raw[2])<<wordShift
}

func supportedMethod(method byte) bool {
	return (method >= methodB32 && method <= methodE16) || method == methodLZMA
}

func inflate(data []byte, head header) ([]byte, error) {
	switch head.method {
	case methodB32:
		return decodeNRV(data, head.plainSize, nrv.VariantB, nrv.Bits32)
	case methodB8:
		return decodeNRV(data, head.plainSize, nrv.VariantB, nrv.Bits8)
	case methodB16:
		return decodeNRV(data, head.plainSize, nrv.VariantB, nrv.Bits16)
	case methodD32:
		return decodeNRV(data, head.plainSize, nrv.VariantD, nrv.Bits32)
	case methodD8:
		return decodeNRV(data, head.plainSize, nrv.VariantD, nrv.Bits8)
	case methodD16:
		return decodeNRV(data, head.plainSize, nrv.VariantD, nrv.Bits16)
	case methodE32:
		return decodeNRV(data, head.plainSize, nrv.VariantE, nrv.Bits32)
	case methodE8:
		return decodeNRV(data, head.plainSize, nrv.VariantE, nrv.Bits8)
	case methodE16:
		return decodeNRV(data, head.plainSize, nrv.VariantE, nrv.Bits16)
	case methodLZMA:
		out, err := lzma.DecodeUPX(data, head.plainSize)
		if errors.Is(err, lzma.ErrTruncated) {
			return nil, ErrTruncated
		}
		if err != nil {
			return nil, ErrFormat
		}
		return out, nil
	default:
		return nil, ErrUnsupported
	}
}

func decodeNRV(data []byte, size int, variant nrv.Variant, width int) ([]byte, error) {
	out, err := nrv.Decode(data, size, variant, width)
	if errors.Is(err, nrv.ErrTruncated) {
		return nil, ErrTruncated
	}
	if errors.Is(err, nrv.ErrWidth) {
		return nil, ErrUnsupported
	}
	if err != nil {
		return nil, ErrFormat
	}
	return out, nil
}
