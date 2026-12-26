// Package szdd provides decompression for Microsoft SZDD files created by
// COMPRESS.EXE and expanded by EXPAND.EXE or LZEXPAND.DLL.
//
// SZDD was used on installation disks for MS-DOS 5.0 through 6.22 and
// Windows 3.x. Compressed files were typically given a trailing underscore,
// such as HIMEM.SY_ or VGA.DR_.
//
// Format references include Stuart Caie's [libmspack] SZDD documentation and
// the [Deark] szdd module by Jason Summers.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [libmspack]: https://www.cabextract.org.uk/libmspack/doc/szdd_kwaj_format.html
// [Deark]: https://entropymine.com/deark/
package szdd

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var (
	ErrFormat  = errors.New("szdd: invalid header")
	ErrCorrupt = errors.New("szdd: corrupt compressed data")
)

const (
	headerLen = 14           // length of the SZDD file header in bytes
	winSize   = 4096         // sliding window size in bytes
	winMask   = winSize - 1  // wraps window offsets within the 4096-byte buffer
	initPos   = winSize - 16 // starting write position in the window
	space     = 0x20         // initial fill byte for the window
	modeA     = 'A'          // only supported SZDD compression mode
	hiShift   = 4            // moves the upper nibble into the high offset bits
	hiMask    = 0xF0         // upper nibble holding high offset bits
	loMask    = 0x0F         // lower nibble holding encoded match length
	minMatch  = 3            // minimum bytes copied by a match token

	magic = "SZDD\x88\xf0\x27\x33" // 8-byte SZDD file signature

	format = "szdd %s: %w"
)

// Reader decompresses a Microsoft SZDD stream.
type Reader struct {
	MissingChar byte   // Original last character of the filename, or 0 if unset.
	Size        uint32 // Expected uncompressed length from the header.

	br      *bufio.Reader // buffered compressed input
	win     [winSize]byte // sliding window of recent output
	pos     int           // next write position in win
	written uint32        // total decompressed bytes emitted so far
	flags   byte          // current 8-token control byte
	mask    byte          // bit mask selecting the next flag in flags
	offset  int           // window offset for the active match copy
	length  int           // remaining bytes in the active match copy
	eof     bool          // true once the end of the stream is reached
	err     error         // sticky error returned on subsequent reads
}

// NewReader reads the SZDD header from r and returns a streaming Reader.
func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReader(r)
	var header [headerLen]byte

	_, err := io.ReadFull(br, header[:])
	if err != nil {
		return nil, fmt.Errorf(format, "read header", err)
	}

	if string(header[0:8]) != magic || header[8] != modeA {
		return nil, ErrFormat
	}

	rd := &Reader{
		MissingChar: header[9],
		Size:        binary.LittleEndian.Uint32(header[10:14]),
		br:          br,
		win:         [winSize]byte{},
		pos:         initPos,
		written:     0,
		flags:       0,
		mask:        0,
		offset:      0,
		length:      0,
		eof:         false,
		err:         nil,
	}
	for i := range rd.win {
		rd.win[i] = space
	}
	return rd, nil
}

// Decompress decompresses a complete SZDD file.
func Decompress(data []byte) ([]byte, error) {
	const maxOutput = 256 << 20 // cap decompressed output at 256 MiB
	r, err := NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}

	out, err := io.ReadAll(io.LimitReader(r, maxOutput+1))
	if err != nil {
		return nil, fmt.Errorf(format, "decompress", err)
	}
	if len(out) > maxOutput {
		return nil, fmt.Errorf(format, "output exceeds limit", ErrCorrupt)
	}
	return out, nil
}

// Close implements [io.Closer]. It does not close the underlying reader.
func (r *Reader) Close() error {
	return nil
}

// Read reads uncompressed bytes into p from the stream.
func (r *Reader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.eof || r.written >= r.Size {
		r.eof = true
		return 0, io.EOF
	}

	var n int
	for n < len(p) && r.written < r.Size {
		if r.length > 0 {
			b := r.win[r.offset&winMask]
			r.offset = (r.offset + 1) & winMask
			r.length--
			r.emit(b, p, &n)
			continue
		}

		err := r.nextToken(p, &n)
		if errors.Is(err, io.EOF) {
			return r.handleEOF(n)
		}
		if err != nil {
			r.err = err
			return n, err
		}
	}

	if r.written >= r.Size {
		r.eof = true
	}
	return n, nil
}

// handleEOF finishes reading at EOF
// or returns ErrCorrupt if output is unexpectantly short.
func (r *Reader) handleEOF(n int) (int, error) {
	if r.written < r.Size {
		r.err = ErrCorrupt
		return n, ErrCorrupt
	}

	r.eof = true
	if n > 0 {
		return n, nil
	}
	return 0, io.EOF
}

// emit appends b to the sliding window and writes it into p at *n.
func (r *Reader) emit(b byte, p []byte, n *int) {
	r.win[r.pos] = b
	r.pos = (r.pos + 1) & winMask
	r.written++
	p[*n] = b
	*n++
}

// nextToken reads the next literal byte or match copy command.
func (r *Reader) nextToken(p []byte, n *int) error {
	if r.mask == 0 {
		f, err := r.br.ReadByte()
		if errors.Is(err, io.EOF) {
			return io.EOF
		}
		if err != nil {
			return fmt.Errorf(format, "token flags", err)
		}
		r.flags = f
		r.mask = 1
	}

	isLiteral := r.flags&r.mask != 0
	r.mask <<= 1

	if isLiteral {
		b, err := r.br.ReadByte()
		if errors.Is(err, io.EOF) {
			return ErrCorrupt
		}
		if err != nil {
			return fmt.Errorf(format, "token literal", err)
		}
		r.emit(b, p, n)
		return nil
	}

	var pair [2]byte
	_, err := io.ReadFull(r.br, pair[:])
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrCorrupt
	}
	if err != nil {
		return fmt.Errorf(format, "token match", err)
	}

	r.offset = int(pair[0]) | (int(pair[1]&hiMask) << hiShift)
	r.length = int(pair[1]&loMask) + minMatch
	return nil
}
