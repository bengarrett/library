// Package dcl decompresses raw PKWARE Data Compression Library Implode streams.
//
// Introduced by PKWARE in 1991, and despite sharing the name Implode, this
// format is separate from ZIP Method 6 in package [zip/explode].
// Instead, it was licensed by PKWARE as a commercial library to developers
// for games, utilities, and enterprise software, and used inside
// InstallShield v3 archives, Blizzard MPQ game files, and many
// 1990s PC installers and databases.
//
// Format references include Mark Adler's [blast] implementation in zlib.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [blast]: https://github.com/madler/zlib/tree/master/contrib/blast
package dcl

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

var (
	ErrCorrupt = errors.New("dcl: corrupt compressed data")
	ErrFormat  = errors.New("dcl: invalid header")
)

const (
	windowSize    = 4096           // sliding window size in bytes
	windowMask    = windowSize - 1 // wraps window index within bounds
	dictionaryMin = 4              // minimum dictionary size exponent
	dictionaryMax = 6              // maximum dictionary size exponent
	maxLength     = 519            // sentinel match length marking end of stream
	minMatch      = 2              // match length that uses 2 distance low bits
	byteBits      = 8              // bits in a byte
	byteMask      = 0xFF           // masks value to a single byte

	format = "dcl %s: %w"
)

// Reader decompresses a data compression library stream.
type Reader struct {
	br  *bufio.Reader
	err error

	buf       uint32           // unread bits packed from lowest bit up
	valid     int              // number of valid bits in buf
	huffman   bool             // true when literals are Huffman-coded
	lowBits   int              // low bits used for match distances
	window    [windowSize]byte // sliding window of recent output
	winPos    int              // next write position in win
	written   int              // total bytes emitted so far
	eof       bool             // true after end-of-stream symbol
	distance  int              // distance back for active match copy
	remaining int              // remaining bytes in active match copy
}

// NewReader reads the 2-byte header from r and returns a streaming Reader.
func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReader(r)
	var header [2]byte
	_, err := io.ReadFull(br, header[:])
	if err != nil {
		return nil, fmt.Errorf(format, "read header", err)
	}

	if header[0] > 1 || header[1] < dictionaryMin || header[1] > dictionaryMax {
		return nil, ErrFormat
	}

	return &Reader{
		br:        br,
		buf:       0,
		valid:     0,
		huffman:   header[0] == 1,
		lowBits:   int(header[1]),
		window:    [windowSize]byte{},
		winPos:    0,
		written:   0,
		eof:       false,
		err:       nil,
		distance:  0,
		remaining: 0,
	}, nil
}

// Decompress decompresses a complete stream.
func Decompress(data []byte) ([]byte, error) {
	r, err := NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}

	out, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf(format, "decompress", err)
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
	if r.eof {
		return 0, io.EOF
	}

	var n int
	for n < len(p) {
		if r.remaining > 0 {
			b := r.window[(r.winPos-r.distance)&windowMask]
			r.emit(p, &n, b)
			r.remaining--
			continue
		}

		err := r.next(p, &n)
		if err == nil {
			continue
		}
		if !errors.Is(err, io.EOF) {
			r.err = err
			return n, err
		}
		r.eof = true
		if n > 0 {
			return n, nil
		}
		return 0, io.EOF
	}
	return n, nil
}

// read returns the next n bits from the stream, starting from the lowest bit.
func (r *Reader) read(n int) (int, error) {
	for r.valid < n {
		b, err := r.br.ReadByte()
		if errors.Is(err, io.EOF) {
			return 0, ErrCorrupt
		}
		if err != nil {
			return 0, fmt.Errorf(format, "read byte", err)
		}
		r.buf |= uint32(b) << r.valid
		r.valid += byteBits
	}
	val := int(r.buf & ((1 << n) - 1))
	r.buf >>= n
	r.valid -= n
	return val, nil
}

// decode reads one Huffman symbol from the stream using table t.
func (r *Reader) decode(t *huffman) (int, error) {
	var code, first, index int
	for length := 1; length <= maxBits; length++ {
		bit, err := r.read(1)
		if err != nil {
			return 0, err
		}
		code |= bit ^ 1
		count := t.count[length]
		if code-count < first {
			return t.symbols[index+(code-first)], nil
		}
		index += count
		first = (first + count) << 1
		code <<= 1
	}
	return 0, ErrCorrupt
}

// next reads the flag bit and decodes either a literal or a match.
func (r *Reader) next(p []byte, n *int) error {
	flag, err := r.read(1)
	if err != nil {
		return err
	}
	if flag == 0 {
		return r.literal(p, n)
	}
	return r.match()
}

func (r *Reader) literal(p []byte, n *int) error {
	var lit int
	var err error
	if r.huffman {
		lt := litTable()
		lit, err = r.decode(&lt)
	} else {
		lit, err = r.read(byteBits)
	}
	if err != nil {
		return err
	}
	r.emit(p, n, byte(lit&byteMask))
	return nil
}

// emit writes b to the sliding window and to p at pos, then advances pos.
func (r *Reader) emit(p []byte, pos *int, b byte) {
	if pos == nil {
		return
	}
	r.window[r.winPos] = b
	r.winPos = (r.winPos + 1) & windowMask
	r.written++
	p[*pos] = b
	*pos++
}

// match decodes a match length and distance pair, or returns io.EOF at end of stream.
func (r *Reader) match() error {
	lengths := lenTable()
	symbol, err := r.decode(&lengths)
	if err != nil {
		return err
	}
	length := lenBase[symbol]
	if extra := lenExtra[symbol]; extra > 0 {
		v, err := r.read(extra)
		if err != nil {
			return err
		}
		length += v
	}
	if length == maxLength {
		return io.EOF
	}

	distances := distTable()
	distHi, err := r.decode(&distances)
	if err != nil {
		return err
	}
	lowBits := r.lowBits
	if length == minMatch {
		lowBits = minMatch
	}
	distLo, err := r.read(lowBits)
	if err != nil {
		return err
	}
	dist := (distHi << lowBits) + distLo + 1
	if dist > r.written || dist > windowSize {
		return ErrCorrupt
	}
	r.distance = dist
	r.remaining = length
	return nil
}
