package lzx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"
)

const (
	sigSize = 10
	hdrSize = 31

	offAttr       = 0
	offUnpacked   = 2
	offPacked     = 6
	offMachine    = 10
	offMode       = 11
	offFlags      = 12
	offCommentLen = 14
	offExtractVer = 15
	offDate       = 18
	offDataCRC    = 22
	offHdrCRC     = 26
	offNameLen    = 30

	flagMerged = 0x01
)

// readSignature checks that the file starts with the LZX signature.
func readSignature(r io.ReaderAt, size int64) (int64, error) {
	if size < sigSize {
		return 0, ErrFormat
	}

	var buf [sigSize]byte
	_, err := r.ReadAt(buf[:], 0)
	if err != nil {
		return 0, fmt.Errorf(format, "read info header", err)
	}

	if buf[0] != 'L' || buf[1] != 'Z' || buf[2] != 'X' {
		return 0, ErrFormat
	}

	return sigSize, nil
}

// readHeader reads the details for the next file in the archive.
func readHeader(r io.ReaderAt, offset, size int64) (*File, int64, bool, error) {
	if offset >= size {
		return nil, offset, true, nil
	}
	if size-offset < hdrSize {
		return nil, offset, true, nil
	}

	var header [hdrSize]byte
	_, err := r.ReadAt(header[:], offset)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, offset, true, nil
		}
		return nil, offset, false, fmt.Errorf(format, "read header", err)
	}

	nameLen := int(header[offNameLen])
	commentLen := int(header[offCommentLen])
	if nameLen == 0 {
		// End of archive marker or padding.
		return nil, offset, true, nil
	}

	total := int64(hdrSize + nameLen + commentLen)
	if offset+total > size {
		return nil, offset, false, ErrFormat
	}

	name, comment, err := readMeta(r, offset+hdrSize, nameLen, commentLen)
	if err != nil {
		return nil, offset, false, err
	}

	err = checkCRC(header, name, comment)
	if err != nil {
		return nil, offset, false, err
	}

	f := newFile(header, name, comment, r, offset+total)
	if int64(f.CompressedSize) > size-f.offset {
		return nil, offset, false, ErrFormat
	}
	nextOffset := f.offset + int64(f.CompressedSize)
	return f, nextOffset, false, nil
}

// newFile populates a File entry from a verified member header.
func newFile(header [hdrSize]byte, name, comment []byte, r io.ReaderAt, offset int64) *File {
	s := strings.ReplaceAll(string(name), "\\", "/")
	return &File{
		Name:           s,
		Comment:        string(comment),
		Method:         header[offMode],
		Flags:          header[offFlags],
		Attributes:     header[offAttr],
		MachineType:    header[offMachine],
		ExtractVersion: header[offExtractVer],
		CompressedSize: binary.LittleEndian.Uint32(header[offPacked:]),
		Size:           binary.LittleEndian.Uint32(header[offUnpacked:]),
		Modified:       decodeDate(binary.LittleEndian.Uint32(header[offDate:])),
		CRC:            binary.LittleEndian.Uint32(header[offDataCRC:]),
		IsDir:          strings.HasSuffix(s, "/"),
		offset:         offset,
		r:              r,
		groupOffset:    0,
		groupPacked:    0,
		groupStart:     0,
		groupTotal:     0,
	}
}

// decodeDate unpacks a 32-bit Amiga LZX timestamp and returns the UTC time.
// The fields are packed from highest bits to lowest as: day, month
// starting at 0 for January, years since 1970, the hour, minute, and seconds.
func decodeDate(d uint32) time.Time {
	if d == 0 {
		return time.Time{}
	}
	const (
		dayShift    = 27
		monthShift  = 23
		yearShift   = 17
		hourShift   = 12
		minuteShift = 6
		fiveBitMask = 0x1F
		fourBitMask = 0x0F
		sixBitMask  = 0x3F
		epochYear   = 1970
	)
	day := int((d >> dayShift) & fiveBitMask)
	month := time.Month(((d >> monthShift) & fourBitMask) + 1)
	year := int((d>>yearShift)&sixBitMask) + epochYear
	hour := int((d >> hourShift) & fiveBitMask)
	minute := int((d >> minuteShift) & sixBitMask)
	second := int(d & sixBitMask)

	if day == 0 || month < time.January || month > time.December {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, second, 0, time.UTC)
}

// readMeta reads a member's filename and optional comment.
func readMeta(r io.ReaderAt, offset int64, nameLen, commentLen int) ([]byte, []byte, error) {
	nameBuf := make([]byte, nameLen)
	_, err := r.ReadAt(nameBuf, offset)
	if err != nil {
		return nil, nil, fmt.Errorf(format, "read filename", err)
	}

	var commentBuf []byte
	if commentLen > 0 {
		commentBuf = make([]byte, commentLen)
		_, err = r.ReadAt(commentBuf, offset+int64(nameLen))
		if err != nil {
			return nil, nil, fmt.Errorf(format, "read comment", err)
		}
	}
	return nameBuf, commentBuf, nil
}

// checkCRC checks the IEEE CRC-32 stored in the member header.
func checkCRC(hdr [hdrSize]byte, name, comment []byte) error {
	expected := binary.LittleEndian.Uint32(hdr[offHdrCRC:])
	if expected == 0 {
		return nil
	}

	clear(hdr[offHdrCRC : offHdrCRC+4])
	h := crc32.NewIEEE()
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(name)
	if len(comment) > 0 {
		_, _ = h.Write(comment)
	}

	if got := h.Sum32(); got != expected {
		return fmt.Errorf("lzx header expected 0x%08X, got 0x%08X: %w",
			expected, got, ErrCRC)
	}
	return nil
}
