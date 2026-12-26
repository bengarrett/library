package dms

import (
	"fmt"
	"io"
	"math"
)

const (
	quickWindowSize = 256
	quickWindowMask = quickWindowSize - 1
	quickStartPos   = 251
	quickEndStep    = 5

	mediumWindowSize = 16384
	mediumWindowMask = mediumWindowSize - 1
	mediumStartPos   = 16318
	mediumEndStep    = 66
	mediumMinMatch   = 3

	bitsPerByte  = 8
	quickLenBits = 2
	tableSize    = 256
)

// bitReader reads bits one at a time from a byte slice.
type bitReader struct {
	data   []byte // raw compressed bytes
	index  int    // next byte index in data
	buffer uint32 // buffered bits waiting to be read
	count  uint   // number of unread bits in buffer
}

// fill loads more bytes into buffer until at least n bits are ready.
func (b *bitReader) fill(n uint) {
	for b.count < n {
		if b.index >= len(b.data) {
			return
		}
		b.buffer = (b.buffer << bitsPerByte) | uint32(b.data[b.index])
		b.index++
		b.count += bitsPerByte
	}
}

// get returns the next n bits from the stream.
func (b *bitReader) get(n uint) (byte, error) {
	if n == 0 || n > bitsPerByte {
		return 0, nil
	}
	b.fill(n)
	if b.count < n {
		return 0, io.ErrUnexpectedEOF
	}
	b.count -= n
	val := (b.buffer >> b.count) & ((1 << n) - 1)
	if val > math.MaxUint8 {
		return 0, io.ErrUnexpectedEOF
	}
	return byte(val), nil
}

// quick unpacks DMS mode 2 tracks using a 256-byte recent-byte buffer.
type quick struct {
	history  [quickWindowSize]byte // recent unpacked bytes used when copying earlier text
	writePos int                   // next write position in history
}

func newQuick() *quick {
	return &quick{
		history:  [quickWindowSize]byte{},
		writePos: quickStartPos,
	}
}

// unpack reads size bytes of mode 2 data from src.
func (q *quick) unpack(src []byte, size int) ([]byte, error) {
	if size <= 0 || size > maxTrackBytes {
		return nil, fmt.Errorf("%w: invalid quick output size %d", ErrInvalid, size)
	}
	bits := bitReader{data: src, index: 0, buffer: 0, count: 0}
	out := make([]byte, 0, size)

	for len(out) < size {
		flag, err := bits.get(1)
		if err != nil {
			return nil, fmt.Errorf("%w: quick stream truncated", ErrInvalid)
		}
		if flag != 0 {
			ch, err := bits.get(bitsPerByte)
			if err != nil {
				return nil, fmt.Errorf("%w: quick literal truncated", ErrInvalid)
			}
			out = append(out, ch)
			q.history[q.writePos&quickWindowMask] = ch
			q.writePos++
			continue
		}
		lenCode, err := bits.get(quickLenBits)
		if err != nil {
			return nil, fmt.Errorf("%w: quick match length truncated", ErrInvalid)
		}
		distByte, err := bits.get(bitsPerByte)
		if err != nil {
			return nil, fmt.Errorf("%w: quick match distance truncated", ErrInvalid)
		}
		length := int(lenCode) + quickLenBits
		readPos := q.writePos - int(distByte) - 1
		for range length {
			if len(out) >= size {
				break
			}
			ch := q.history[readPos&quickWindowMask]
			readPos++
			out = append(out, ch)
			q.history[q.writePos&quickWindowMask] = ch
			q.writePos++
		}
	}

	q.writePos = (q.writePos + quickEndStep) & quickWindowMask
	return out, nil
}

// medium unpacks DMS mode 3 tracks using a 16 KiB recent-byte buffer.
type medium struct {
	history  [mediumWindowSize]byte // recent unpacked bytes used when copying earlier text
	writePos int                    // next write position in history
	distCode [tableSize]byte        // starting upper byte for copy distances
	distLen  [tableSize]byte        // extra bits to read for copy distances
}

func newMedium() *medium {
	distCode, distLen := distanceTables()
	return &medium{
		history:  [mediumWindowSize]byte{},
		writePos: mediumStartPos,
		distCode: distCode,
		distLen:  distLen,
	}
}

// unpack reads size bytes of mode 3 data from src.
func (m *medium) unpack(src []byte, size int) ([]byte, error) {
	if size <= 0 || size > maxTrackBytes {
		return nil, fmt.Errorf("%w: invalid medium output size %d", ErrInvalid, size)
	}
	bits := bitReader{data: src, index: 0, buffer: 0, count: 0}
	out := make([]byte, 0, size)

	for len(out) < size {
		flag, err := bits.get(1)
		if err != nil {
			return nil, fmt.Errorf("%w: medium stream truncated", ErrInvalid)
		}
		if flag != 0 {
			ch, err := bits.get(bitsPerByte)
			if err != nil {
				return nil, fmt.Errorf("%w: medium literal truncated", ErrInvalid)
			}
			out = append(out, ch)
			m.history[m.writePos&mediumWindowMask] = ch
			m.writePos++
			continue
		}
		length, dist, err := m.match(&bits)
		if err != nil {
			return nil, err
		}
		readPos := m.writePos - dist - 1
		for range length {
			if len(out) >= size {
				break
			}
			ch := m.history[readPos&mediumWindowMask]
			readPos++
			out = append(out, ch)
			m.history[m.writePos&mediumWindowMask] = ch
			m.writePos++
		}
	}

	m.writePos = (m.writePos + mediumEndStep) & mediumWindowMask
	return out, nil
}

// match reads a copy length and distance for a mode 3 back-reference.
func (m *medium) match(bits *bitReader) (int, int, error) {
	code, err := bits.get(bitsPerByte)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: medium match length truncated", ErrInvalid)
	}
	length := int(m.distCode[code]) + mediumMinMatch
	extraBits := uint(m.distLen[code])
	extra, err := bits.get(extraBits)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: medium match distance high truncated", ErrInvalid)
	}
	code = (code << extraBits) | extra
	extraBits = uint(m.distLen[code])
	extra, err = bits.get(extraBits)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: medium match distance low truncated", ErrInvalid)
	}
	dist := (int(m.distCode[code]) << bitsPerByte) | (((int(code) << extraBits) | int(extra)) & byteMask)
	return length, dist, nil
}

// distanceTables builds the shared copy-distance lookup tables used by modes 3 and 4.
func distanceTables() ([tableSize]byte, [tableSize]byte) {
	var code, length [tableSize]byte
	// band defines a group of consecutive distance codes with the same repeat count and bit width.
	type band struct {
		count int
		rep   int
		bits  byte
	}
	const (
		b1Count, b1Rep, b1Bits = 1, 32, 3
		b2Count, b2Rep, b2Bits = 3, 16, 4
		b3Count, b3Rep, b3Bits = 8, 8, 5
		b4Count, b4Rep, b4Bits = 12, 4, 6
		b5Count, b5Rep, b5Bits = 24, 2, 7
		b6Count, b6Rep, b6Bits = 16, 1, 8
	)
	bands := [...]band{
		{count: b1Count, rep: b1Rep, bits: b1Bits},
		{count: b2Count, rep: b2Rep, bits: b2Bits},
		{count: b3Count, rep: b3Rep, bits: b3Bits},
		{count: b4Count, rep: b4Rep, bits: b4Bits},
		{count: b5Count, rep: b5Rep, bits: b5Bits},
		{count: b6Count, rep: b6Rep, bits: b6Bits},
	}
	idx := 0
	var val byte
	for _, b := range bands {
		for range b.count {
			for range b.rep {
				code[idx] = val
				length[idx] = b.bits
				idx++
			}
			val++
		}
	}
	return code, length
}
