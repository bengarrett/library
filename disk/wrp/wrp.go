// Package wrp decompresses Amiga Warp v1.1 disk images into 880 KiB ADF images.
//
// It also extracts any embedded BBS banner comment from track 0xFFFF.
//
// The wrp format was created by SDS Software in 1987 and was extremely popular
// on Commodore Amiga bulletin boards. The far more common [Warp v1.1] was likely
// published in 1989, with the decompression tools released as freeware.
//
// All Warp v1.1 compression modes are supported:
//   - Mode 0: Stored
//   - Mode 1: LZW with RLE
//   - Mode 2: ARC-style Huffman with RLE
//   - Mode 3: RLE only
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [Warp v1.1]: https://discmaster.textfiles.com/browse/12730/GoldFishApril1994_CD1.img/d2xx/d243/warputil/warputil.zoo
package wrp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

var (
	ErrInvalid     = errors.New("wrp: invalid v1.1 archive")
	ErrUnsupported = errors.New("wrp: unsupported raw tracks")
)

const (
	// Chunk header layout.
	headerLen   = 26     // byte length of each chunk header
	magicLen    = 10     // byte length of "Warp v1.1\x00" magic
	trackStart  = 10     // start offset of track number
	trackEnd    = 12     // end offset of track number
	sideStart   = 12     // start offset of 3-byte side field
	trackBanner = 0xFFFF // track number marking a BBS banner chunk
	algoHiIdx   = 18     // high byte of compression mode
	algoLoIdx   = 19     // low byte of compression mode
	sizeStart   = 22     // start offset of compressed payload size
	sizeEnd     = 26     // end offset of compressed payload size

	// Amiga DD disk geometry.
	cylinders = 80                            // number of cylinders per disk
	sides     = 2                             // number of sides per cylinder
	trackSize = 11 * 512                      // 5,632 bytes per Amiga DD track
	adfSize   = cylinders * sides * trackSize // total size of an 880 KiB ADF image
	maxChunk  = 64 * 1024                     // maximum allowed compressed payload size

	format = "wrp %s: %w" // error wrapping format
)

// algo identifies the Warp v1.1 chunk compression mode.
type algo byte

const (
	algoStore   algo = iota // 0: stored uncompressed
	algoLZW                 // 1: 12-bit Unix LZW + RLE
	algoHuffman             // 2: ARC Huffman + RLE
	algoRLE                 // 3: RLE only
)

// Image holds the decompressed 880 KiB Amiga ADF image and optional BBS banners.
type Image struct {
	Data    []byte   // raw 880 KiB Amiga ADF disk data
	Banner  string   // first BBS banner comment from track 0xFFFF, if any
	Banners []string // all BBS banner comments from track 0xFFFF
}

// addBanner appends a non-empty banner chunk and populates Banner with the first one.
func (img *Image) addBanner(decoded []byte) {
	if len(decoded) == 0 {
		return
	}
	text := string(decoded)
	if img.Banner == "" {
		img.Banner = text
	}
	img.Banners = append(img.Banners, text)
}

// Open opens and decompresses the named file.
func Open(name string) (*Image, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf(format, "open "+name, err)
	}
	defer f.Close()
	return Read(f)
}

// Read decompresses a stream into an 880 KiB ADF Image.
func Read(r io.Reader) (*Image, error) {
	img := &Image{
		Data:    make([]byte, adfSize),
		Banner:  "",
		Banners: nil,
	}

	var (
		hdr   rawHeader
		buf   []byte
		count int
	)
	for {
		done, err := readHeader(r, &hdr, count)
		if err != nil {
			return nil, err
		}
		if done {
			break
		}
		h, err := validate(&hdr)
		if errors.Is(err, ErrUnsupported) {
			return img, ErrUnsupported
		}
		if err != nil {
			return nil, err
		}
		count++

		if int(h.size) > cap(buf) {
			buf = make([]byte, h.size)
		}
		raw := buf[:h.size]
		_, err = io.ReadFull(r, raw)
		if err != nil {
			return nil, fmt.Errorf(format, "payload", err)
		}

		decoded, ok := chunk(raw, h.method)
		if !ok {
			return nil, ErrInvalid
		}

		if h.track == trackBanner {
			img.addBanner(decoded)
			continue
		}
		side, ok := diskSide(hdr[sideStart : sideStart+3])
		if !ok || h.track >= cylinders {
			return nil, ErrInvalid
		}
		off := (int(h.track)*sides + side) * trackSize
		copy(img.Data[off:off+trackSize], decoded)
	}

	if count == 0 {
		return nil, ErrInvalid
	}
	return img, nil
}

// ReadBanners reads every embedded banner block from r without unpacking disk tracks.
func ReadBanners(r io.Reader) ([]string, error) {
	var (
		banners []string
		hdr     rawHeader
		count   int
	)
	for {
		done, err := readHeader(r, &hdr, count)
		if err != nil {
			return nil, err
		}
		if done {
			break
		}
		h, err := validate(&hdr)
		if errors.Is(err, ErrUnsupported) {
			break
		}
		if err != nil {
			return nil, err
		}
		count++

		if h.track != trackBanner {
			skipErr := skipBytes(r, int64(h.size))
			if skipErr != nil {
				return nil, skipErr
			}
			continue
		}

		raw := make([]byte, h.size)
		_, err = io.ReadFull(r, raw)
		if err != nil {
			return nil, fmt.Errorf(format, "payload", err)
		}
		decoded, ok := chunk(raw, h.method)
		if !ok {
			return nil, ErrInvalid
		}
		if len(decoded) > 0 {
			banners = append(banners, string(decoded))
		}
	}

	if count == 0 {
		return nil, ErrInvalid
	}
	return banners, nil
}

// skipBytes moves past n bytes in r, seeking when supported.
func skipBytes(r io.Reader, n int64) error {
	if n <= 0 {
		return nil
	}
	if s, ok := r.(io.Seeker); ok {
		_, err := s.Seek(n, io.SeekCurrent)
		if err != nil {
			return fmt.Errorf(format, "seek", err)
		}
		return nil
	}
	_, err := io.CopyN(io.Discard, r, n)
	if err != nil {
		return fmt.Errorf(format, "skip", err)
	}
	return nil
}

// rawHeader is the fixed 26-byte buffer for a Warp v1.1 chunk header.
type rawHeader [headerLen]byte

// readHeader reads the next chunk header and reports true when EOF or trailing padding is reached.
func readHeader(r io.Reader, hdr *rawHeader, count int) (bool, error) {
	n, err := io.ReadFull(r, hdr[:])
	if errors.Is(err, io.EOF) || (errors.Is(err, io.ErrUnexpectedEOF) && count > 0 && padding(hdr[:n])) {
		return true, nil
	}
	if err != nil {
		if count == 0 {
			return false, ErrInvalid
		}
		return false, fmt.Errorf(format, "header", err)
	}

	if count > 0 && padding(hdr[:]) {
		return true, nil
	}

	return false, nil
}

type header struct {
	track  uint16 // track number, or trackBanner for a BBS banner
	method algo   // compression mode used for the payload
	size   uint32 // compressed payload size in bytes
}

// validate checks the chunk header magic, mode, and size and returns its fields.
func validate(hdr *rawHeader) (header, error) {
	if string(hdr[:magicLen]) != "Warp v1.1\x00" {
		return header{}, ErrInvalid
	}

	track := binary.BigEndian.Uint16(hdr[trackStart:trackEnd])
	if hdr[algoHiIdx] != 0 || hdr[algoLoIdx] > byte(algoRLE) {
		// Bytes 16..17 equal to 0x0002 mark Warp raw (non-sector) track records.
		if track != trackBanner && hdr[16] == 0 && hdr[17] == 2 {
			return header{}, ErrUnsupported
		}
		return header{}, ErrInvalid
	}

	size := binary.BigEndian.Uint32(hdr[sizeStart:sizeEnd])
	if size > maxChunk {
		return header{}, ErrInvalid
	}

	return header{
		track:  track,
		method: algo(hdr[algoLoIdx]),
		size:   size,
	}, nil
}

// padding reports whether b contains only trailing DOS EOF or zero padding bytes.
func padding(b []byte) bool {
	for _, c := range b {
		if c != 0x1A && c != 0x00 {
			return false
		}
	}
	return true
}

// diskSide decodes the 3-byte side field into disk side 0 or 1.
func diskSide(b []byte) (int, bool) {
	switch {
	case bytes.Equal(b, []byte("TOP")):
		return 0, true
	case bytes.Equal(b, []byte("BOT")):
		return 1, true
	case b[0] == 0 && b[1] < sides:
		return int(b[1]), true
	default:
		return 0, false
	}
}

// chunk decompresses raw according to compression mode a.
func chunk(raw []byte, a algo) ([]byte, bool) {
	switch a {
	case algoStore:
		return raw, true
	case algoLZW:
		return unpackLZW(raw)
	case algoHuffman:
		return huffman(raw)
	case algoRLE:
		return unpack(raw)
	default:
		return nil, false
	}
}
