package zoo

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math"
)

const (
	lzwClear   = 256
	lzwEOF     = 257
	lzwFirst   = 258
	lzwMaxCode = 8192
	lzwMinBits = 9
	lzwMaxBits = 13
	byteBits   = 8
)

type bitReader struct {
	r   *bufio.Reader
	buf uint32
	n   uint
}

func (b *bitReader) readBits(count uint) (uint16, error) {
	for b.n < count {
		by, err := b.r.ReadByte()
		if err != nil {
			return 0, fmt.Errorf("zoo lzw read byte: %w", err)
		}
		b.buf |= uint32(by) << b.n
		b.n += byteBits
	}
	val := b.buf & ((1 << count) - 1)
	b.buf >>= count
	b.n -= count
	if val > math.MaxUint16 {
		return 0, ErrCorrupt
	}
	return uint16(val), nil
}

type lzwState struct {
	prefix    [lzwMaxCode]uint16
	suffix    [lzwMaxCode]byte
	stack     [lzwMaxCode]byte
	nextCode  uint16
	codeSize  uint
	prevCode  uint16
	firstChar byte
	hasPrev   bool
}

func (s *lzwState) reset() {
	s.nextCode = lzwFirst
	s.codeSize = lzwMinBits
	s.hasPrev = false
}

func (s *lzwState) decodeCode(code uint16, out *bytes.Buffer) error {
	var top int
	cur := code

	if cur == s.nextCode {
		if !s.hasPrev {
			return ErrCorrupt
		}
		s.stack[top] = s.firstChar
		top++
		cur = s.prevCode
	} else if cur > s.nextCode {
		return ErrCorrupt
	}

	for cur >= lzwFirst {
		if top >= lzwMaxCode-1 {
			return ErrCorrupt
		}
		s.stack[top] = s.suffix[cur]
		top++
		cur = s.prefix[cur]
	}

	if cur >= lzwClear {
		return ErrCorrupt
	}

	s.firstChar = byte(cur)
	s.stack[top] = s.firstChar
	top++

	for top > 0 {
		top--
		out.WriteByte(s.stack[top])
	}

	if s.hasPrev && s.nextCode < lzwMaxCode {
		s.prefix[s.nextCode] = s.prevCode
		s.suffix[s.nextCode] = s.firstChar
		s.nextCode++
		if s.nextCode == (1<<s.codeSize) && s.codeSize < lzwMaxBits {
			s.codeSize++
		}
	}

	s.prevCode = code
	s.hasPrev = true
	return nil
}

func decodeLZW(r io.Reader, size int) ([]byte, error) {
	if size < 0 {
		return nil, ErrFormat
	}
	br := &bitReader{r: bufio.NewReader(r), buf: 0, n: 0}
	var state lzwState
	state.reset()

	var out bytes.Buffer
	for {
		code, err := br.readBits(state.codeSize)
		if err != nil {
			return nil, err
		}
		switch code {
		case lzwEOF:
			return out.Bytes(), nil
		case lzwClear:
			state.reset()
		default:
			err = state.decodeCode(code, &out)
			if err != nil {
				return nil, err
			}
			if out.Len() > size {
				return nil, ErrFormat
			}
		}
	}
}
