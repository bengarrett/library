// Package td0 decodes Sydex TeleDisk floppy disk images to raw sector
// image files.
//
// According to an [abandoned webpage] TeleDisk was a tool released as
// shareware by Sydex and was in popular use around 1990. However,
// they claim it was purchased by New Technologies Inc in 2000 and also
// the shareware sales method was dropped in April 1991.
//
// Format references by Dave Dunfield:
//   - [td0notes.txt]
//   - [teledisk.htm]
//
// [abandoned webpage]: http://www.fpns.net/willy/wteledsk.htm
// [td0notes.txt]: http://dunfield.classiccmp.org/img42841/td0notes.txt
// [teledisk.htm]: http://dunfield.classiccmp.org/img42841/teledisk.htm
package td0

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

var (
	ErrHeader    = errors.New("td0: invalid header")
	ErrTruncated = errors.New("td0: truncated data")
	ErrEncoding  = errors.New("td0: unsupported sector encoding")
)

const (
	// File and block header sizes in bytes.
	headerSize  = 12
	commentSize = 10
	trackSize   = 4
	sectorSize  = 6

	// File signatures.
	normalSig   = "TD"
	advancedSig = "td"

	// Sector and track markers.
	commentFlag = 0x80 // file has a comment block

	format    = "td0 %s: %w"
	emptyFlag = 0x30 // sector has no data or is empty
	tracksEnd = 0xff // end of track list

	// Value offsets and units.
	baseYear    = 1900 // year offset in comment date
	sectorUnit  = 128  // smallest sector size in bytes
	lenSize     = 2    // size of the sector payload length field
	maxSizeCode = 6    // largest standard floppy sector size code, 8192 bytes

	// Sector encoding modes.
	rawMode    = 0 // raw bytes
	repeatMode = 1 // repeated 2-byte pattern
	rleMode    = 2 // run-length encoded blocks

	// Repeat and RLE block sizes in bytes.
	repeatSize = 4 // 2-byte count and 2-byte pattern
	rleSize    = 2 // kind byte and length byte
	rleUnit    = 2 // pattern length multiplier
)

// Header represents the 12-byte main TD0 file header.
type Header struct {
	Signature string // "TD" for normal or "td" for advanced compression
	Sequence  byte   // volume sequence number starting at 0
	CheckSig  byte   // check value shared by all volumes in a set
	Version   byte   // TeleDisk format version
	DataRate  byte   // floppy data rate code
	DriveType byte   // source drive type code
	Stepping  byte   // track stepping and comment flag bits
	DOSAlloc  byte   // DOS allocation flag
	Sides     byte   // number of disk sides
	CRC       uint16 // checksum of the first 10 header bytes
	Advanced  bool   // true when the image uses advanced compression
}

// Comment represents the optional TD0 comment block.
type Comment struct {
	CRC    uint16    // checksum of the comment header and text
	Length uint16    // length of the comment text in bytes
	Time   time.Time // date and time the comment was created
	Text   string    // comment text with null bytes converted to newlines
}

// Image holds the TD0 header, optional comment block, and decoded raw disk image.
type Image struct {
	Header  Header
	Comment Comment
	Data    []byte
}

// Open opens the named TD0 file and decodes it.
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

// Read reads and decodes a TD0 image from r.
func Read(r io.Reader) (*Image, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxDecompressed+1))
	if err != nil {
		return nil, fmt.Errorf(format, "read", err)
	}
	if len(raw) > maxDecompressed {
		return nil, fmt.Errorf("%w: input exceeds %d bytes", ErrEncoding, maxDecompressed)
	}
	return decode(raw)
}

// sector holds the location and decoded bytes of a single floppy sector.
type sector struct {
	cyl  byte   // cylinder or track number
	head byte   // disk side or head number
	num  byte   // sector number on the track
	size int    // decoded sector size in bytes
	data []byte // decoded sector bytes
}

// ReadHeader reads the header from data.
func ReadHeader(data []byte) (Header, error) {
	if len(data) < headerSize {
		return Header{}, ErrTruncated
	}
	sig := string(data[:2])
	if sig != normalSig && sig != advancedSig {
		return Header{}, ErrHeader
	}
	return Header{
		Signature: sig,
		Sequence:  data[2],
		CheckSig:  data[3],
		Version:   data[4],
		DataRate:  data[5],
		DriveType: data[6],
		Stepping:  data[7],
		DOSAlloc:  data[8],
		Sides:     data[9],
		CRC:       binary.LittleEndian.Uint16(data[10:12]),
		Advanced:  sig == advancedSig,
	}, nil
}

// payload returns the uncompressed track and comment stream starting after the header.
func payload(data []byte, h Header) ([]byte, error) {
	raw := data[headerSize:]
	if !h.Advanced {
		return raw, nil
	}
	return decompress(raw)
}

// ReadComment parses the optional comment block from data.
func ReadComment(data []byte) (Comment, bool, error) {
	var empty Comment

	h, err := ReadHeader(data)
	if err != nil {
		return empty, false, err
	}

	if h.Stepping&commentFlag == 0 {
		return empty, false, nil
	}

	stream, err := payload(data, h)
	if err != nil {
		return empty, false, err
	}

	cmt, _, err := readComment(stream)
	if err != nil {
		return empty, false, err
	}
	return cmt, true, nil
}

// readComment reads the readComment block at the start of stream
// and returns it along with the bytes consumed.
func readComment(stream []byte) (Comment, int, error) {
	if len(stream) < commentSize {
		return Comment{}, 0, ErrTruncated
	}

	length := binary.LittleEndian.Uint16(stream[2:4])
	end := commentSize + int(length)
	if end > len(stream) {
		return Comment{}, 0, ErrTruncated
	}

	year := int(stream[4]) + baseYear
	month := time.Month(stream[5] + 1)
	day := int(stream[6])
	hour := int(stream[7])
	minute := int(stream[8])
	second := int(stream[9])
	text := strings.ReplaceAll(string(stream[commentSize:end]), "\x00", "\n")
	text = strings.TrimRight(text, "\r\n ")

	return Comment{
		CRC:    binary.LittleEndian.Uint16(stream[0:2]),
		Length: length,
		Time:   time.Date(year, month, day, hour, minute, second, 0, time.UTC),
		Text:   text,
	}, end, nil
}

// Decode converts an image using normal or advanced compression into
// a flat raw floppy disk image.
func Decode(data []byte) ([]byte, error) {
	img, err := decode(data)
	if err != nil {
		return nil, err
	}
	return img.Data, nil
}

func decode(data []byte) (*Image, error) {
	// Don't verify CRCs; older and patched TD0 files can still decode cleanly with bad ones.
	header, err := ReadHeader(data)
	if err != nil {
		return nil, err
	}

	stream, err := payload(data, header)
	if err != nil {
		return nil, err
	}

	pos := 0
	var comment Comment
	if header.Stepping&commentFlag != 0 {
		var consumed int
		comment, consumed, err = readComment(stream)
		if err != nil {
			return nil, err
		}
		pos += consumed
	}

	var sectors []sector
	for pos < len(stream) {
		if pos+trackSize > len(stream) {
			break
		}
		count := stream[pos]
		if count == tracksEnd {
			break
		}
		pos += trackSize

		for range int(count) {
			sec, next, err := readSector(stream, pos)
			if err != nil {
				return nil, err
			}
			pos = next
			sectors = append(sectors, sec)
		}
	}

	return &Image{
		Header:  header,
		Comment: comment,
		Data:    assembleImage(sectors),
	}, nil
}

// readSector reads one sector header and payload from stream at pos,
// returning the sector and next offset.
func readSector(stream []byte, pos int) (sector, int, error) {
	if pos+sectorSize > len(stream) {
		return sector{}, 0, ErrTruncated
	}

	cyl := stream[pos]
	head := stream[pos+1]
	num := stream[pos+2]
	sizeCode := stream[pos+3]
	flags := stream[pos+4]
	pos += sectorSize

	if sizeCode > maxSizeCode {
		return sector{}, 0, ErrTruncated
	}
	size := sectorUnit << sizeCode
	sec := sector{
		cyl: cyl, head: head, num: num, size: size, data: nil,
	}

	// sectors with flag bit 0x30 meaning no data field
	// and the DOS is empty carry no payload.
	if flags&emptyFlag != 0 {
		sec.data = make([]byte, size)
		return sec, pos, nil
	}

	if pos+lenSize > len(stream) {
		return sector{}, 0, ErrTruncated
	}

	length := int(binary.LittleEndian.Uint16(stream[pos : pos+lenSize]))
	pos += lenSize
	if length < 1 || pos+length > len(stream) {
		return sector{}, 0, ErrTruncated
	}

	decoded, err := data(stream[pos:pos+length], size)
	if err != nil {
		return sector{}, 0, err
	}
	sec.data = decoded
	return sec, pos + length, nil
}

// data unpacks a sector payload according to its encoding mode byte
// and fits it to size bytes.
func data(raw []byte, size int) ([]byte, error) {
	if len(raw) == 0 {
		return nil, ErrTruncated
	}

	encoding := raw[0]
	body := raw[1:]

	switch encoding {
	case rawMode:
		b := make([]byte, size)
		copy(b, body)
		return b, nil

	case repeatMode:
		if len(body) < repeatSize {
			return nil, ErrTruncated
		}

		count := int(binary.LittleEndian.Uint16(body[0:2]))
		pattern := body[2:4]
		b := make([]byte, 0, size)
		for range count {
			if len(b) >= size {
				break
			}
			b = append(b, pattern[0], pattern[1])
		}
		return fitSize(b, size), nil

	case rleMode:
		return decodeRLE(body, size)

	default:
		return nil, fmt.Errorf("%w: %d", ErrEncoding, encoding)
	}
}

// decodeRLE unpacks run-length encoded blocks into size bytes.
func decodeRLE(body []byte, size int) ([]byte, error) {
	b := make([]byte, 0, size)
	pos := 0

	for pos < len(body) && len(b) < size {
		if pos+rleSize > len(body) {
			return nil, ErrTruncated
		}

		kind := int(body[pos])
		count := int(body[pos+1])
		pos += rleSize

		// literal run copying count raw bytes
		if kind == 0 {
			if pos+count > len(body) {
				return nil, ErrTruncated
			}
			b = append(b, body[pos:pos+count]...)
			pos += count
			continue
		}

		// pattern run repeating the pattern count times
		width := kind * rleUnit
		if pos+width > len(body) {
			return nil, ErrTruncated
		}

		pattern := body[pos : pos+width]
		pos += width
		for range count {
			if len(b) >= size {
				break
			}
			b = append(b, pattern...)
		}
	}
	return fitSize(b, size), nil
}

func fitSize(b []byte, size int) []byte {
	if len(b) >= size {
		return b[:size]
	}
	out := make([]byte, size)
	copy(out, b)
	return out
}

// assembleImage sorts sectors by cylinder, head, and number
// and joins their bytes into one disk image.
func assembleImage(sectors []sector) []byte {
	if len(sectors) == 0 {
		return nil
	}

	sort.Slice(sectors, func(i, j int) bool {
		if sectors[i].cyl != sectors[j].cyl {
			return sectors[i].cyl < sectors[j].cyl
		}
		if sectors[i].head != sectors[j].head {
			return sectors[i].head < sectors[j].head
		}
		return sectors[i].num < sectors[j].num
	})

	total := 0
	for _, s := range sectors {
		total += s.size
	}
	img := make([]byte, 0, total)
	for _, s := range sectors {
		img = append(img, s.data...)
	}
	return img
}
