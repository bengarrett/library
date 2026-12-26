// Package expand registers the legacy ZIP Reduce decompression method with [archive/zip].
//
// Expand was a decompression method authored in 1989 by Phil Katz
// and used in his MS-DOS compression tool, PKZip v0.90.
//
// It is referred to as ZIP Reduce/Expand, methods 2, 3, 4, 5,
// and is based on the LZ77 algorithm.
//
// This package was first prompted using Gemini in August 2026 and
// manually cleaned to be idiomatic and readable.
//
// In 2020, Jason Summers authored a collection of public domain libraries named [oldunzip].
// In-depth [information] on Reduce was authored by Hans Wennborg in 2021,
// who programmed the public domain [reduce.c].
//
// [oldunzip]: https://github.com/jsummers/oldunzip
// [information]: https://www.hanshq.net/zip2.html#reduce
// [reduce.c]: https://www.hanshq.net/files/hwzip/reduce.c
//
//nolint:gochecknoglobals
package expand

import (
	"archive/zip"
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
)

var ErrData = errors.New("expand: corrupt compressed data")

const (
	Expand2 uint16 = iota + 2 // Method 2: Reduced/Expand with compression factor 1
	Expand3                   // Method 3: Reduced/Expand with compression factor 2
	Expand4                   // Method 4: Reduced/Expand with compression factor 3
	Expand5                   // Method 5: Reduced/Expand with compression factor 4
)

const (
	dle     = 144  // marker byte introducing a copy command
	winSize = 4096 // sliding dictionary size in bytes
	mask    = 0xFF // masks a decoded value to one byte

	format = "expand %s: %w"

	zipSig      = 0x04034b50 // local file header signature
	headerLen   = 30         // local file header length in bytes
	flagOff     = 6          // general purpose bit flag offset
	uncompOff   = 22         // uncompressed size field offset
	nameOff     = 26         // filename length offset
	extraOff    = 28         // extra field length offset
	flagDesc    = 1 << 3     // bit flag indicating trailing data descriptor
	maxNameLen  = 65_535     // maximum filename length
	maxExtraLen = 65_535     // maximum extra field length
	maxLookback = headerLen + maxNameLen + maxExtraLen
)

var registerOnce sync.Once

// Register registers the [expand] decompressor methods globally with [archive/zip].
func Register() {
	registerOnce.Do(func() {
		zip.RegisterDecompressor(Expand2, dcomp2)
		zip.RegisterDecompressor(Expand3, dcomp3)
		zip.RegisterDecompressor(Expand4, dcomp4)
		zip.RegisterDecompressor(Expand5, dcomp5)
	})
}

// followerSet holds the likely next bytes for a given previous byte.
type followerSet struct {
	size      uint8    // number of valid entries in followers
	bits      uint8    // bit width needed to index into followers
	followers [32]byte // candidate next bytes
}

// expand reads a ZIP Reduce/Expand compressed stream.
type expand struct {
	r         *bufio.Reader    // buffered compressed input
	factor    int              // compression factor from 1 to 4
	bits      uint32           // unread bits from the input stream
	bitCount  uint             // number of valid bits in bits
	followers [256]followerSet // follower sets indexed by previous byte
	loaded    bool             // true once the follower sets are loaded
	prev      byte             // last decoded byte
	window    [winSize]byte    // sliding dictionary of recent output
	pos       int              // next write position in window
	written   int64            // total decoded bytes emitted so far
	limit     int64            // uncompressed size from ZIP local header, when known
	hasLimit  bool             // true when limit holds a valid uncompressed size
	buf       []byte           // pending decoded bytes not yet returned
	offset    int              // read offset into buf
	err       error            // sticky error to return once buf drains
}

// dcomp returns an [io.ReadCloser] that decodes methods 2, 3, 4, or 5 streams.
func dcomp(r io.Reader, method uint16) io.ReadCloser {
	const size = 512
	factor := int(method - 1)
	limit, hasLimit := findUncompressedSize(r)
	return &expand{
		r:         bufio.NewReader(r),
		factor:    factor,
		bits:      0,
		bitCount:  0,
		followers: [256]followerSet{},
		loaded:    false,
		prev:      0,
		window:    [winSize]byte{},
		pos:       0,
		written:   0,
		limit:     limit,
		hasLimit:  hasLimit,
		buf:       make([]byte, 0, size),
		offset:    0,
		err:       nil,
	}
}

// findUncompressedSize inspects the ZIP local file header preceding an
// [io.SectionReader] to learn the entry's uncompressed size. Reduce streams
// have no end-of-stream symbol, so trailing padding bits can otherwise emit
// extra bytes past UncompressedSize64.
func findUncompressedSize(r io.Reader) (int64, bool) {
	sr, ok := any(r).(interface {
		Outer() (io.ReaderAt, int64, int64)
	})
	if !ok {
		return 0, false
	}
	outer, off, _ := sr.Outer()
	if outer == nil || off < headerLen {
		return 0, false
	}

	size := min(off, maxLookback)
	buf := make([]byte, size)
	start := off - size
	n, err := outer.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, false
	}
	buf = buf[:n]

	for i := len(buf) - headerLen; i >= 0; i-- {
		if binary.LittleEndian.Uint32(buf[i:i+4]) != zipSig {
			continue
		}
		fname := int64(binary.LittleEndian.Uint16(buf[i+nameOff : i+nameOff+2]))
		extra := int64(binary.LittleEndian.Uint16(buf[i+extraOff : i+extraOff+2]))
		if start+int64(i)+headerLen+fname+extra != off {
			continue
		}
		flags := binary.LittleEndian.Uint16(buf[i+flagOff : i+flagOff+2])
		uncomp := binary.LittleEndian.Uint32(buf[i+uncompOff : i+uncompOff+4])
		if uncomp == math.MaxUint32 || (flags&flagDesc != 0 && uncomp == 0) {
			return 0, false
		}
		return int64(uncomp), true
	}
	return 0, false
}

func dcomp2(r io.Reader) io.ReadCloser {
	return dcomp(r, Expand2)
}

func dcomp3(r io.Reader) io.ReadCloser {
	return dcomp(r, Expand3)
}

func dcomp4(r io.Reader) io.ReadCloser {
	return dcomp(r, Expand4)
}

func dcomp5(r io.Reader) io.ReadCloser {
	return dcomp(r, Expand5)
}

func (e *expand) Close() error {
	return nil
}

// Read fills p with expanded bytes from the stream.
func (e *expand) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if e.hasLimit && e.limit == 0 {
		return 0, io.EOF
	}

	if !e.loaded {
		err := e.loadFollowers()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
	}

	for e.offset >= len(e.buf) {
		if e.err != nil {
			return 0, e.err
		}
		if e.hasLimit && e.written >= e.limit {
			return 0, io.EOF
		}
		e.buf = e.buf[:0]
		e.offset = 0

		err := e.next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.EOF
			}
			e.err = err
			if len(e.buf) == 0 {
				return 0, err
			}
			break
		}
	}

	n := copy(p, e.buf[e.offset:])
	e.offset += n
	return n, nil
}

// loadFollowers reads the 256 follower sets from the start of the stream.
func (e *expand) loadFollowers() error {
	const bits = 6
	const maxBytes = 32
	for i := 255; i >= 0; i-- {
		n, err := e.code(bits)
		if err != nil {
			return err
		}
		if n > maxBytes {
			return ErrData
		}

		e.followers[i].size = uint8(n)
		e.followers[i].bits = followerBits(int(n))

		const bits = 8
		for j := range n {
			b, err := e.code(bits)
			if err != nil {
				return err
			}
			e.followers[i].followers[j] = byte(b & mask)
		}
	}

	e.loaded = true

	return nil
}

// followerBits returns the number of bits needed to index n followers.
func followerBits(n int) uint8 {
	const (
		b16      = 16
		b8       = 8
		b4       = 4
		b2       = 2
		b0       = 0
		indices5 = 5
		indices4 = 4
		indices3 = 3
		indices2 = 2
		indices1 = 1
	)
	switch {
	case n > b16:
		return indices5
	case n > b8:
		return indices4
	case n > b4:
		return indices3
	case n > b2:
		return indices2
	case n > b0:
		return indices1
	default:
		return 0
	}
}

// code reads and returns the next bits from the stream.
func (e *expand) code(bits uint) (uint32, error) {
	for e.bitCount < bits {
		b, err := e.r.ReadByte()
		if err != nil {
			return 0, fmt.Errorf(format, "code byte", err)
		}

		e.bits |= uint32(b) << e.bitCount
		e.bitCount += 8
	}

	val := e.bits & ((1 << bits) - 1)
	e.bits >>= bits
	e.bitCount -= bits

	return val, nil
}

// traverse decodes the next byte using the previous byte's follower set.
func (e *expand) traverse() (byte, error) {
	fset := &e.followers[e.prev]
	if fset.size == 0 {
		return e.readLiteral()
	}

	tag, err := e.code(1)
	if err != nil {
		return 0, err
	}
	if tag == 1 {
		return e.readLiteral()
	}

	idx, err := e.code(uint(fset.bits))
	if err != nil {
		return 0, err
	}
	if idx >= uint32(fset.size) {
		return 0, ErrData
	}

	b := fset.followers[idx]
	e.prev = b
	return b, nil
}

// readLiteral reads a raw 8-bit byte from the stream.
func (e *expand) readLiteral() (byte, error) {
	const bits = 8
	n, err := e.code(bits)
	if err != nil {
		return 0, err
	}

	b := byte(n & mask)
	e.prev = b
	return b, nil
}

// next decodes the next literal byte or copy command into buf.
func (e *expand) next() error {
	b, err := e.traverse()
	if err != nil {
		return err
	}

	if b != dle {
		e.emitByte(b)
		return nil
	}

	v, err := e.traverse()
	if err != nil {
		return err
	}

	if v == 0 {
		e.emitByte(dle)
		return nil
	}

	const byteBits = 8
	bits := uint(byteBits - e.factor)
	masks := uint32((1 << bits) - 1)

	matchs := uint32(v) & masks
	if matchs == masks {
		extraLen, err := e.traverse()
		if err != nil {
			return err
		}
		matchs += uint32(extraLen)
	}

	matchs += 3

	w, err := e.traverse()
	if err != nil {
		return err
	}

	distance := int((uint32(v)>>bits)*256 + uint32(w) + 1)
	for range matchs {
		var out byte
		if int64(distance) <= e.written {
			copyPos := (e.pos - distance + winSize) % winSize
			out = e.window[copyPos]
		}
		e.emitByte(out)
	}

	return nil
}

// emitByte writes b to the sliding window and pending output buffer.
func (e *expand) emitByte(b byte) {
	if e.hasLimit && e.written >= e.limit {
		return
	}
	e.window[e.pos] = b
	e.pos = (e.pos + 1) % winSize
	e.written++
	e.buf = append(e.buf, b)
}
