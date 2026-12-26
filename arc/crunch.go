package arc

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/bengarrett/library/rle90"
)

const (
	initBits     = 9   // starting lzw code width
	crunchedBits = 12  // max code width for method 8
	squashedBits = 13  // max code width for method 9
	reset        = 256 // clears the dictionary
	first        = 257 // first usable dictionary entry
	bitsPerByte  = 8   // bits per byte
)

// uncrunch decompresses data compressed with ARC method 8.
// It is the most common method found in ARC archives.
func uncrunch(r io.Reader) ([]byte, error) {
	var c decoder
	err := c.init(r, false)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}

	data, err := c.decode(r)
	if err != nil {
		return nil, err
	}
	return rle90.Decode(data), nil
}

// unsquash decompresses data compressed with the non-standard and
// incompatible squashing method from PKWARE.
// It was used in their tools PKARC and PKPAK, before they moved onto PKZIP.
func unsquash(r io.Reader) ([]byte, error) {
	var c decoder
	err := c.init(r, true)
	if err != nil {
		return nil, err
	}

	data, err := c.decode(r)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// decode unpacks the stream from r using the configured dictionary settings.
func (c *decoder) decode(r io.Reader) ([]byte, error) {
	tbl := newTable(c.tableSize)

	const padding = 3
	buf := make([]byte, squashedBits+padding)

	prevCode, err := c.code(r, buf)
	if err != nil {
		return nil, err
	}
	if prevCode < 0 || prevCode >= reset {
		const format = "invalid initial code %d: %w"
		return nil, fmt.Errorf(format, prevCode, ErrCorrupt)
	}

	var out bytes.Buffer
	b := byte(prevCode)
	out.WriteByte(b)

	for {
		next, err := c.next(r, buf)
		if err != nil {
			return nil, err
		}
		if next == -1 {
			return out.Bytes(), nil
		}

		var length int
		b, length, err = tbl.expand(next, prevCode, b, c.nextFree)
		if err != nil {
			return nil, err
		}

		for length > 0 {
			length--
			out.WriteByte(tbl.stack[length])
		}

		if c.nextFree < c.tableSize {
			tbl.prefix[c.nextFree] = prevCode
			tbl.suffix[c.nextFree] = b
			c.nextFree++
		}
		prevCode = next
	}
}

type table struct {
	prefix []int  // links each code to its previous code
	suffix []byte // final byte appended by each code
	stack  []byte // scratch buffer for reversing decoded symbols
}

func newTable(size int) table {
	suffix := make([]byte, size)
	for i := range reset {
		suffix[i] = byte(i)
	}
	return table{
		prefix: make([]int, size),
		suffix: suffix,
		stack:  make([]byte, size),
	}
}

// expand returns the first character of the decoded string and the number of decoded bytes.
func (t table) expand(next, prev int, b byte, nextFree int) (
	firstChar byte, length int, err error, //nolint:nonamedreturns
) {
	if next >= nextFree {
		if next > nextFree {
			const format = "invalid code %d value, which is > %d free dictionary value: %w"
			return 0, 0, fmt.Errorf(format, next, nextFree, ErrCorrupt)
		}
		t.stack[length] = b
		length++
		next = prev
	}

	for next >= reset {
		if length >= len(t.stack) {
			return 0, 0, ErrCorrupt
		}
		t.stack[length] = t.suffix[next]
		length++
		next = t.prefix[next]
	}
	if next < 0 || length >= len(t.stack) {
		return 0, 0, ErrCorrupt
	}

	firstChar = t.suffix[next]
	t.stack[length] = firstChar
	length++

	return firstChar, length, nil
}

type decoder struct {
	reset     bool // set when a dictionary reset marker is seen
	width     int  // current bit width
	maxWidth  int  // maximum permitted bit width
	nextFree  int  // next free dictionary entry
	offset    int  // current bit position
	maxOffset int  // maximum bit offset in buffer
	maxCode   int  // maximum code value at current width
	tableSize int  // total dictionary capacity
}

// init configures bit-width limits and validates the crunched header byte when not squashed.
func (c *decoder) init(r io.Reader, squash bool) error {
	c.maxWidth = squashedBits
	if !squash {
		var header [1]byte
		_, err := io.ReadFull(r, header[:])
		if err != nil {
			return fmt.Errorf("read bit width header: %w", err)
		}
		if int(header[0]) != crunchedBits {
			return fmt.Errorf("%w: unsupported bit width %d", ErrCorrupt, header[0])
		}
		c.maxWidth = crunchedBits
	}

	c.tableSize = 1 << c.maxWidth
	c.nextFree = first
	c.width = initBits
	c.maxCode = (1 << initBits) - 1
	return nil
}

// next returns the unpacked LZW code word and handles any reset markers.
func (c *decoder) next(r io.Reader, buf []byte) (int, error) {
	val, err := c.code(r, buf)
	if err != nil || val != reset {
		return val, err
	}
	c.reset = true
	c.nextFree = first - 1
	return c.code(r, buf)
}

// step adjusts the current bit width or resets it after a reset marker.
func (c *decoder) step() {
	if c.reset {
		c.width = initBits
		c.maxCode = (1 << c.width) - 1
		c.reset = false
		return
	}
	if c.nextFree <= c.maxCode {
		return
	}
	c.width++
	if c.width == c.maxWidth {
		c.maxCode = c.tableSize
		return
	}
	c.maxCode = (1 << c.width) - 1
}

// refill reads the next block of bytes into the buffer.
func (c *decoder) refill(r io.Reader, buf []byte) (bool, error) {
	// clear any trailing padding bytes
	buf[c.width] = 0
	buf[c.width+1] = 0
	buf[c.width+2] = 0

	n, err := io.ReadFull(r, buf[:c.width])
	if n <= 0 {
		return false, nil
	}

	c.offset = 0
	c.maxOffset = (n * bitsPerByte) - (c.width - 1)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, fmt.Errorf("code refill: %w", err)
	}

	return true, nil
}

// code extracts the next variable-length bit code from the buffer.
func (c *decoder) code(r io.Reader, buf []byte) (int, error) {
	if c.reset || c.offset >= c.maxOffset || c.nextFree > c.maxCode {
		c.step()
		ok, err := c.refill(r, buf)
		if err != nil {
			return -1, err
		}
		if !ok {
			return -1, nil
		}
	}

	offset := c.offset
	bits := c.width

	const rShift = 3
	index := offset >> rShift
	offset &= 7

	code := int(buf[index] >> offset)
	index++
	bits -= (bitsPerByte - offset)
	offset = bitsPerByte - offset

	if bits >= bitsPerByte {
		code |= int(buf[index]) << offset
		index++
		offset += bitsPerByte
		bits -= bitsPerByte
	}

	code |= (int(buf[index]) & ((1 << bits) - 1)) << offset
	c.offset += c.width

	return code & ((1 << c.maxWidth) - 1), nil
}
