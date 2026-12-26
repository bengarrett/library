// Package xpk decompresses Amiga XPK single-file compression containers.
//
// The name XPK is derived from [eXternal PacKer]. The format
// can pack using any number of compression schemes, and this implementation
// supports GZIP, BZP2 (xpkBZP2.library by Oliver Roberts, decoded via Go's
// [compress/bzip2]), NUKE (LZ77 with split forward/backward streams, referencing
// [xpk_Source.lha] and [ancient]), and NONE.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [eXternal PacKer]: https://fileformats.archiveteam.org/wiki/XPK
// [xpk_Source.lha]: https://aminet.net/package/util/pack/xpk_Source.lha
// [ancient]: https://github.com/temisu/ancient
package xpk

import (
	"bytes"
	"compress/bzip2"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var (
	ErrFormat  = errors.New("xpk: invalid archive")
	ErrPacker  = errors.New("xpk: unsupported sub-packer")
	ErrCorrupt = errors.New("xpk: corrupt compressed data")
)

const (
	// File header.
	magic    = "XPKF"
	hdrSize  = 36   // fixed size of the file header in bytes
	flagLong = 0x01 // file uses 12-byte chunk headers instead of 8-byte

	// Chunk headers and types.
	shortHdr  = 8  // short chunk header in bytes
	longHdr   = 12 // long chunk header in bytes
	chunkRaw  = 0  // uncompressed chunk
	chunkPack = 1  // packed chunk
	chunkEnd  = 15 // marks end of chunk stream
	alignMask = 3  // rounds chunk size up to 4-byte boundary

	// Safety limits.
	initCap  = 1 << 20   // cap initial output buffer at 1 MiB
	maxChunk = 256 << 20 // cap each zlib chunk expansion at 256 MiB

	format = "xpk %s: %w"
)

// Packer identifies an XPK sub-packer by its 4-byte code.
type Packer string

const (
	PackerNone  Packer = "NONE" // uncompressed data
	PackerGzip  Packer = "GZIP" // zlib deflate compression
	PackerBzip2 Packer = "BZP2" // bzip2 compression
	PackerNuke  Packer = "NUKE" // LZ77 compression with split streams
)

// Header describes an XPKF container.
type Header struct {
	Packer         Packer // compression method used for the file
	CompressedSize uint32 // packed size in bytes
	Size           uint32 // original size in bytes
	Flags          byte   // header option flags, such as long chunk headers
	Extra          uint16 // extra header length in bytes, unused for now
}

// Reader provides read access to the decompressed stream of an XPKF file.
type Reader struct {
	Header

	r    io.ReaderAt
	size int64
}

// NewReader returns a new Reader reading from r, which must have the given size.
func NewReader(r io.ReaderAt, size int64) (*Reader, error) {
	if size < hdrSize {
		return nil, ErrFormat
	}

	var header [hdrSize]byte
	_, err := r.ReadAt(header[:], 0)
	if err != nil {
		return nil, fmt.Errorf(format, "read header", err)
	}
	if string(header[0:4]) != magic {
		return nil, ErrFormat
	}

	compsize := binary.BigEndian.Uint32(header[4:8])
	packer := Packer(header[8:12])
	orgsize := binary.BigEndian.Uint32(header[12:16])
	flags := header[32]

	return &Reader{
		Packer:         packer,
		CompressedSize: compsize,
		Size:           orgsize,
		Flags:          flags,
		Extra:          0,
		r:              r,
		size:           size,
	}, nil
}

// chunkHeader holds the basic details read from the start of a chunk.
type chunkHeader struct {
	kind         byte  // chunk kind, such as raw, packed, or end
	length       int64 // packed data length in bytes
	uncompressed int64 // original uncompressed chunk size in bytes
	size         int64 // header length in bytes
}

// Open unpacks the file and returns a reader for the original data.
func (r *Reader) Open() (io.ReadCloser, error) {
	switch r.Packer {
	case PackerNone, PackerGzip, PackerBzip2, PackerNuke:
	default:
		return nil, fmt.Errorf("%w: %s", ErrPacker, r.Packer)
	}

	// short chunks use an 8-byte header
	// long chunks use a 12-byte header
	header := r.Flags&flagLong != 0
	pos := int64(hdrSize)

	var out bytes.Buffer
	out.Grow(int(min(r.Size, uint32(initCap))))

	for pos < r.size {
		ch, ok, err := r.read(pos, header)
		if err != nil {
			return nil, err
		}
		if !ok || ch.kind == chunkEnd {
			break
		}

		offset := pos + ch.size
		if offset+ch.length > r.size {
			return nil, ErrCorrupt
		}

		sr := io.NewSectionReader(r.r, offset, ch.length)
		err = r.unpack(&out, sr, ch)
		if err != nil {
			return nil, err
		}

		// Chunks are padded to a 4-byte boundary.
		pos = offset + (ch.length+alignMask)&^alignMask
	}

	return io.NopCloser(bytes.NewReader(out.Bytes())), nil
}

// unpack writes a single raw or packed chunk into dst.
func (r *Reader) unpack(dst *bytes.Buffer, src io.Reader, ch chunkHeader) error {
	switch ch.kind {
	case chunkRaw:
		_, err := io.Copy(dst, src)
		if err != nil {
			return fmt.Errorf(format, "copy raw chunk", err)
		}
		return nil

	case chunkPack:
		switch r.Packer {
		case PackerNone:
			_, err := io.Copy(dst, src)
			if err != nil {
				return fmt.Errorf(format, "copy chunk", err)
			}
			return nil
		case PackerGzip:
			return copyZlib(dst, src)
		case PackerBzip2:
			return copyBzip2(dst, src)
		case PackerNuke:
			return copyNuke(dst, src, ch.uncompressed)
		default:
			return fmt.Errorf("%w: %s", ErrPacker, r.Packer)
		}

	default:
		return fmt.Errorf("%w: unknown chunk kind %d", ErrCorrupt, ch.kind)
	}
}

// read gets the header for the next chunk starting at pos.
// It returns false when there are not enough bytes left for a full header,
// or an error if reading from the file fails.
func (r *Reader) read(pos int64, long bool) (chunkHeader, bool, error) {
	var zero chunkHeader
	size := int64(shortHdr)
	if long {
		size = longHdr
	}

	if pos+size > r.size {
		return zero, false, nil
	}

	var buf [longHdr]byte
	_, err := r.r.ReadAt(buf[:size], pos)
	if err != nil {
		return zero, false, fmt.Errorf(format, "read chunk header", err)
	}

	length := int64(binary.BigEndian.Uint16(buf[4:6]))
	uncompressed := int64(binary.BigEndian.Uint16(buf[6:8]))
	if long {
		length = int64(binary.BigEndian.Uint32(buf[4:8]))
		uncompressed = int64(binary.BigEndian.Uint32(buf[8:12]))
	}
	return chunkHeader{kind: buf[0], length: length, uncompressed: uncompressed, size: size}, true, nil
}

// copyBzip2 unpacks a single bzip2 chunk into dst.
func copyBzip2(dst *bytes.Buffer, src io.Reader) error {
	n, err := io.Copy(dst, io.LimitReader(bzip2.NewReader(src), maxChunk+1))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	if n > maxChunk {
		return ErrCorrupt
	}
	return nil
}

// copyZlib unpacks a single zlib chunk into dst.
func copyZlib(dst *bytes.Buffer, src io.Reader) error {
	zr, err := zlib.NewReader(src)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCorrupt, err)
	}

	n, copyErr := io.Copy(dst, io.LimitReader(zr, maxChunk+1))
	closeErr := zr.Close()
	if copyErr != nil {
		return fmt.Errorf("%w: %w", ErrCorrupt, copyErr)
	}
	if n > maxChunk {
		return ErrCorrupt
	}
	if closeErr != nil {
		return fmt.Errorf("%w: %w", ErrCorrupt, closeErr)
	}
	return nil
}
