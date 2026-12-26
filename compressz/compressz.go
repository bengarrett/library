// Package compressz decompresses Unix compress .Z files.
//
// These files are created by the classic Unix compress utility and compatible
// tools such as ncompress.
//
// The .Z format uses adaptive Lempel-Ziv-Welch (LZW) compression with
// LSB-first variable-width codes starting at 9 bits and growing up to a
// header-specified maximum of 9 to 16 bits. When block mode is enabled
// (header bit 7), code 256 acts as a clear code that resets the dictionary
// and aligns the input stream to an 8-code group boundary.
//
// Format references include the [ncompress] source code and the [Deark]
// compress module by Jason Summers.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [ncompress]: https://github.com/vapier/ncompress
// [Deark]: https://entropymine.com/deark/
package compressz

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

var (
	ErrFormat  = errors.New("compressz: invalid header")
	ErrCorrupt = errors.New("compressz: corrupt stream")
)

const (
	// Header layout and magic signature.
	headerSize   = 3    // byte length of header
	magic0       = 0x1F // first magic byte
	magic1       = 0x9D // second magic byte
	blockMask    = 0x80 // header flag for block mode
	reservedMask = 0x60 // reserved header bits, must be zero
	bitsMask     = 0x1F // header mask for max code width

	// LZW code widths and dictionary limits.
	initBits     = 9                 // starting lzw code width
	maxBitsLimit = 16                // maximum allowed lzw code width
	clearCode    = 256               // resets dictionary in block mode
	firstBlock   = 257               // first dictionary code in block mode
	firstRaw     = 256               // first dictionary code without block mode
	maxCodes     = 1 << maxBitsLimit // maximum dictionary entries
	noCode       = ^uint32(0)        // sentinel for no previous code

	// Byte and bit-group helpers.
	byteBits = 8    // bits per byte and codes per group
	byteMask = 0xFF // low byte mask

	format = "compressz %s: %w"
)

// Reader reads uncompressed data from a Unix compress (.Z) stream.
type Reader struct {
	BlockMode bool // Does the stream enables clear-code, 256 dictionary resets.
	MaxBits   int  // MaxBits is the maximum LZW code width from the header.
	r         *bytes.Reader
}

// NewReader reads a Unix compress stream from r, validates its header,
// and returns a Reader for the uncompressed data.
func NewReader(r io.Reader) (*Reader, error) {
	src, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf(format, "read", err)
	}

	blockMode, maxBits, err := header(src)
	if err != nil {
		return nil, err
	}

	d := newDecoder(src[headerSize:], maxBits, blockMode)
	out, err := d.decode()
	if err != nil {
		return nil, err
	}

	return &Reader{
		BlockMode: blockMode,
		MaxBits:   maxBits,
		r:         bytes.NewReader(out),
	}, nil
}

// Decompress decompresses a complete Unix compress file.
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

// Read reads uncompressed bytes into p from the stream.
func (r *Reader) Read(p []byte) (int, error) {
	return r.r.Read(p) //nolint:wrapcheck // bytes.Reader only returns io.EOF
}

// Close implements [io.Closer]. It does not close the underlying reader.
func (r *Reader) Close() error {
	return nil
}

// header validates the 3-byte .Z header and returns block mode and max code width.
func header(src []byte) (block bool, limit int, err error) { //nolint:nonamedreturns
	if len(src) < headerSize || src[0] != magic0 || src[1] != magic1 {
		return false, 0, ErrFormat
	}

	flags := src[2]
	if flags&reservedMask != 0 {
		return false, 0, ErrFormat
	}

	block = flags&blockMask != 0
	limit = int(flags & bitsMask)
	if limit < initBits || limit > maxBitsLimit {
		return false, 0, ErrFormat
	}

	return block, limit, nil
}

type decoder struct {
	br        bitReader        // reads variable-width codes from the input
	prefix    [maxCodes]uint32 // links each dictionary code to its previous code
	suffix    [maxCodes]byte   // final byte appended by each dictionary code
	stack     [maxCodes]byte   // scratch buffer for reversing decoded symbols
	blockMode bool             // enables clear-code dictionary resets
	maxBits   int              // maximum code width from the header
	maxCode   uint32           // upper bound on dictionary entries
	firstCode uint32           // first usable dictionary code
	codeSize  int              // current bit width for reading codes
	nextCode  uint32           // next dictionary index to assign
	prevCode  uint32           // previously decoded code
	firstChar byte             // first byte of the last decoded string
}

func newDecoder(src []byte, maxBits int, blockMode bool) *decoder {
	firstCode := uint32(firstRaw)
	if blockMode {
		firstCode = firstBlock
	}
	d := &decoder{
		br:        bitReader{src: src, pos: 0, buf: 0, valid: 0, groups: 0},
		prefix:    [maxCodes]uint32{},
		suffix:    [maxCodes]byte{},
		stack:     [maxCodes]byte{},
		blockMode: blockMode,
		maxBits:   maxBits,
		maxCode:   uint32(1) << maxBits,
		firstCode: firstCode,
		codeSize:  initBits,
		nextCode:  firstCode,
		prevCode:  noCode,
		firstChar: 0,
	}
	for i := range clearCode {
		d.suffix[i] = byte(i)
	}
	return d
}

// decode reads and expands LZW codes until the input stream ends.
func (d *decoder) decode() ([]byte, error) {
	const maxOutput = 256 << 20 // cap decompressed output at 256 MiB
	var out []byte
	for {
		code, ok := d.br.read(d.codeSize)
		if !ok {
			return out, nil
		}
		if d.blockMode && code == clearCode {
			d.reset()
			continue
		}

		depth, err := d.symbol(code)
		if err != nil {
			return nil, err
		}
		for depth > 0 {
			if len(out) >= maxOutput {
				return nil, ErrCorrupt
			}
			depth--
			out = append(out, d.stack[depth])
		}
		d.add(code)
	}
}

// reset clears the dictionary and aligns the bit reader to an 8-code boundary.
func (d *decoder) reset() {
	d.br.align(d.codeSize)
	d.codeSize = initBits
	d.nextCode = d.firstCode
	d.prevCode = noCode
}

// symbol expands code onto d.stack in reverse order and returns its length.
func (d *decoder) symbol(code uint32) (int, error) {
	depth := 0
	switch {
	case code == d.nextCode && d.prevCode != noCode:
		d.stack[depth] = d.firstChar
		depth++
		code = d.prevCode
	case code >= d.nextCode:
		return 0, ErrCorrupt
	}

	for code >= clearCode {
		if depth >= len(d.stack) {
			return 0, ErrCorrupt
		}

		d.stack[depth] = d.suffix[code]
		depth++
		code = d.prefix[code]
		if code == noCode {
			return 0, ErrCorrupt
		}
	}

	d.firstChar = byte(code & byteMask)
	d.stack[depth] = d.firstChar
	return depth + 1, nil
}

// add appends a new dictionary entry and widens codeSize when full.
func (d *decoder) add(code uint32) {
	if d.prevCode != noCode && d.nextCode < d.maxCode {
		d.prefix[d.nextCode] = d.prevCode
		d.suffix[d.nextCode] = d.firstChar
		d.nextCode++
		if d.nextCode == (uint32(1)<<d.codeSize) && d.codeSize < d.maxBits {
			d.br.align(d.codeSize)
			d.codeSize++
		}
	}
	d.prevCode = code
}

type bitReader struct {
	src    []byte // input bytes to read from
	pos    int    // next unread byte index in src
	buf    uint32 // buffered unread bits, least significant first
	valid  int    // number of valid bits currently in buf
	groups int    // codes read in the current 8-code group
}

// read reads the next code of the given bit width, starting from the lowest bits.
func (r *bitReader) read(width int) (uint32, bool) {
	for r.valid < width {
		if r.pos >= len(r.src) {
			return 0, false
		}
		r.buf |= uint32(r.src[r.pos]) << r.valid
		r.pos++
		r.valid += byteBits
	}
	code := r.buf & ((1 << width) - 1)
	r.buf >>= width
	r.valid -= width
	r.groups = (r.groups + 1) % byteBits
	return code, true
}

// align discards remaining codes in the current 8-code group.
func (r *bitReader) align(width int) {
	if r.groups == 0 {
		return
	}
	skip := (byteBits - r.groups) * width
	for skip > 0 {
		if r.valid == 0 {
			if r.pos >= len(r.src) {
				break
			}
			r.buf = uint32(r.src[r.pos])
			r.pos++
			r.valid = byteBits
		}
		take := min(skip, r.valid)
		r.buf >>= take
		r.valid -= take
		skip -= take
	}
	r.groups = 0
}
