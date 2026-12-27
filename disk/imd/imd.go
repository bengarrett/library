// Package imd decodes Dave Dunfield's ImageDisk (.IMD) floppy disk images
// to raw sector image files.
//
// ImageDisk was first released as freeware by Dave Dunfield in August 2005
// as a DOS replacement for Sydex's older TeleDisk utility. It preserves the
// exact physical track layout, data rate, sector numbering, and read errors
// of vintage soft-sectored floppy disks using standard PC floppy controllers,
// which made .IMD the de facto archival format for sites like Bitsavers.
// The widely used v1.18 release shipped in March 2012, and companion tools
// such as TD02IMD allow older TeleDisk images to be converted into IMD files.
//
// Format reference by Dave Dunfield:
//   - [IMD.TXT]
//
// [IMD.TXT]: http://dunfield.classiccmp.org/img/index.htm
package imd

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

var (
	ErrHeader    = errors.New("imd: invalid header")
	ErrTruncated = errors.New("imd: truncated data")
	ErrInvalid   = errors.New("imd: invalid track or sector")
)

const (
	// Header and track layout.
	signature       = "IMD "
	commentEnd      = 0x1a
	trackHeaderSize = 5

	// Head byte flags and mask.
	headMask    = 0x0f
	headMapFlag = 0x40
	cylMapFlag  = 0x80

	// Sector geometry constants.
	sectorUnit  = 128
	maxSizeCode = 6 // 128 << 6 == 8192 bytes

	// Sector record status codes.
	statusUnavailable    = 0
	statusNormal         = 1
	statusNormalComp     = 2
	statusDeleted        = 3
	statusDeletedComp    = 4
	statusNormalErr      = 5
	statusNormalErrComp  = 6
	statusDeletedErr     = 7
	statusDeletedErrComp = 8

	// Date layout used in standard ImageDisk headers ("d/m/yyyy hh:mm:ss").
	headerTimeLayout = "2/1/2006 15:04:05"
	minTimeFields    = 3 // version, date, time

	// Safety limits.
	maxHeaderSize   = 1 << 20  // 1 MiB header scan cap
	maxDecompressed = 16 << 20 // 16 MiB cap, matching td0

	format = "imd %s: %w"
)

// mode identifies the recording mode and data transfer rate of an IMD track.
type mode byte

const (
	fm500 mode = iota
	fm300
	fm250
	mfm500
	mfm300
	mfm250
)

// Header holds metadata parsed from the ASCII header block preceding 0x1A.
type Header struct {
	Version string    // ImageDisk version token (e.g. "1.18"), if present
	Created time.Time // creation timestamp from header line in UTC, zero if unset
	Comment string    // optional comment lines following the first line
}

// Image holds the IMD header metadata and decoded raw disk image bytes.
type Image struct {
	Header Header
	Data   []byte
}

type sector struct {
	cyl  byte
	head byte
	num  byte
	data []byte
}

// Open opens the named IMD file and decodes it.
func Open(name string) (*Image, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf(format, "open "+name, err)
	}
	defer func() {
		_ = f.Close()
	}()

	return Read(f)
}

// Read reads and decodes an IMD image from r.
func Read(r io.Reader) (*Image, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxDecompressed+1))
	if err != nil {
		return nil, fmt.Errorf(format, "read", err)
	}
	if len(raw) > maxDecompressed {
		return nil, fmt.Errorf("%w: input exceeds %d bytes", ErrInvalid, maxDecompressed)
	}
	return decode(raw)
}

// ReadHeader parses the ASCII header block from r without decoding tracks.
func ReadHeader(r io.Reader) (Header, error) {
	br := bufio.NewReader(io.LimitReader(r, maxHeaderSize+1))
	raw, err := br.ReadBytes(commentEnd)
	if err != nil && !errors.Is(err, io.EOF) {
		return Header{}, fmt.Errorf(format, "read header", err)
	}
	if len(raw) > maxHeaderSize {
		return Header{}, fmt.Errorf("%w: header exceeds %d bytes", ErrHeader, maxHeaderSize)
	}
	hdr, _, err := parseHeader(raw)
	return hdr, err
}

// ReadComment reads the optional comment text from r.
func ReadComment(r io.Reader) (string, error) {
	hdr, err := ReadHeader(r)
	if err != nil {
		return "", err
	}
	return hdr.Comment, nil
}

// Decode converts an IMD image into a flat raw floppy disk image sorted by
// cylinder, head, and sector number.
func Decode(data []byte) ([]byte, error) {
	img, err := decode(data)
	if err != nil {
		return nil, err
	}
	return img.Data, nil
}

func parseHeader(data []byte) (Header, int, error) {
	if len(data) < len(signature) {
		return Header{}, 0, ErrTruncated
	}
	if string(data[:len(signature)]) != signature {
		return Header{}, 0, ErrHeader
	}

	end := bytes.IndexByte(data, commentEnd)
	if end < 0 {
		return Header{}, 0, ErrHeader
	}

	text := strings.ReplaceAll(string(data[len(signature):end]), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")

	firstLine, rest, _ := strings.Cut(text, "\n")
	version, ts := parseFirstLine(firstLine)
	comment := strings.TrimRight(rest, "\n ")

	return Header{
		Version: version,
		Created: ts,
		Comment: comment,
	}, end + 1, nil
}

func parseFirstLine(line string) (string, time.Time) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", time.Time{}
	}

	version := strings.TrimSuffix(fields[0], ":")
	if version == "TD" && len(fields) > 1 {
		// TD02IMD headers read: "IMD TD 1.5 3.5 LD MFM S-step, 2 sides dd/mm/yyyy hh:mm:ss".
		version = version + " " + strings.TrimSuffix(fields[1], ":")
	}
	if len(fields) < minTimeFields {
		return version, time.Time{}
	}

	// Standard ImageDisk format: "IMD 1.17:  5/10/2008 11:09:53"
	// (single-digit day/month are space-padded; TD02IMD appends the timestamp at the end).
	ts, err := time.Parse(headerTimeLayout, fields[len(fields)-2]+" "+fields[len(fields)-1])
	if err != nil {
		return version, time.Time{}
	}
	return version, ts.UTC()
}

func decode(data []byte) (*Image, error) {
	header, pos, err := parseHeader(data)
	if err != nil {
		return nil, err
	}

	var sectors []sector
	total := 0
	for pos < len(data) {
		trackSectors, next, trackBytes, err := readTrack(data, pos)
		if err != nil {
			return nil, err
		}
		total += trackBytes
		if total > maxDecompressed {
			return nil, fmt.Errorf("%w: decoded output exceeds %d bytes", ErrInvalid, maxDecompressed)
		}
		sectors = append(sectors, trackSectors...)
		pos = next
	}

	return &Image{
		Header: header,
		Data:   assembleImage(sectors),
	}, nil
}

func readTrack(stream []byte, pos int) ([]sector, int, int, error) {
	if pos+trackHeaderSize > len(stream) {
		return nil, 0, 0, ErrTruncated
	}

	trackMode := mode(stream[pos])
	cyl := stream[pos+1]
	headByte := stream[pos+2]
	nsecs := int(stream[pos+3])
	sizeCode := stream[pos+4]
	pos += trackHeaderSize

	if trackMode > mfm250 {
		return nil, 0, 0, fmt.Errorf("%w: mode %d", ErrInvalid, trackMode)
	}
	if sizeCode > maxSizeCode {
		return nil, 0, 0, fmt.Errorf("%w: size code %d", ErrInvalid, sizeCode)
	}

	sectorSize := sectorUnit << sizeCode
	head := headByte & headMask

	sectorMap, pos, err := readMap(stream, pos, nsecs)
	if err != nil {
		return nil, 0, 0, err
	}
	cylMap, pos, err := readOptionalMap(stream, pos, nsecs, headByte&cylMapFlag != 0)
	if err != nil {
		return nil, 0, 0, err
	}
	headMap, pos, err := readOptionalMap(stream, pos, nsecs, headByte&headMapFlag != 0)
	if err != nil {
		return nil, 0, 0, err
	}

	sectors := make([]sector, 0, nsecs)
	for i := range nsecs {
		secData, next, err := readSectorData(stream, pos, sectorSize)
		if err != nil {
			return nil, 0, 0, err
		}
		pos = next

		secCyl := cyl
		if cylMap != nil {
			secCyl = cylMap[i]
		}
		secHead := head
		if headMap != nil {
			secHead = headMap[i]
		}

		sectors = append(sectors, sector{
			cyl:  secCyl,
			head: secHead,
			num:  sectorMap[i],
			data: secData,
		})
	}

	return sectors, pos, nsecs * sectorSize, nil
}

func readMap(stream []byte, pos, count int) ([]byte, int, error) {
	if pos+count > len(stream) {
		return nil, 0, ErrTruncated
	}
	return stream[pos : pos+count], pos + count, nil
}

func readOptionalMap(stream []byte, pos, count int, present bool) ([]byte, int, error) {
	if !present {
		return nil, pos, nil
	}
	return readMap(stream, pos, count)
}

func readSectorData(stream []byte, pos, size int) ([]byte, int, error) {
	if pos >= len(stream) {
		return nil, 0, ErrTruncated
	}

	status := stream[pos]
	pos++

	switch status {
	case statusUnavailable:
		return make([]byte, size), pos, nil

	case statusNormal, statusDeleted, statusNormalErr, statusDeletedErr:
		if pos+size > len(stream) {
			return nil, 0, ErrTruncated
		}
		buf := make([]byte, size)
		copy(buf, stream[pos:pos+size])
		return buf, pos + size, nil

	case statusNormalComp, statusDeletedComp, statusNormalErrComp, statusDeletedErrComp:
		if pos >= len(stream) {
			return nil, 0, ErrTruncated
		}
		fill := stream[pos]
		buf := bytes.Repeat([]byte{fill}, size)
		return buf, pos + 1, nil

	default:
		return nil, 0, fmt.Errorf("%w: status %d", ErrInvalid, status)
	}
}

func assembleImage(sectors []sector) []byte {
	if len(sectors) == 0 {
		return nil
	}

	slices.SortFunc(sectors, func(a, b sector) int {
		return cmp.Or(
			cmp.Compare(a.cyl, b.cyl),
			cmp.Compare(a.head, b.head),
			cmp.Compare(a.num, b.num),
		)
	})

	total := 0
	for _, s := range sectors {
		total += len(s.data)
	}
	img := make([]byte, 0, total)
	for _, s := range sectors {
		img = append(img, s.data...)
	}
	return img
}
