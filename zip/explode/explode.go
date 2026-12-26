// Package explode registers the legacy ZIP Implode decompression method with [archive/zip].
//
// Explode was a decompression method authored in 1989 by Phil Katz
// and used in his MS-DOS compression tool, PKZip v0.91.
//
// It is referred to as ZIP Implode/Explode method 6
// and is based on the LZ77 algorithm.
//
// This package was first prompted using Gemini in August 2026 and
// manually cleaned to be idiomatic and readable.
//
// In October 2026, a major logic design issue was discovered and fixed.
// The package failed to support sliding dictionaries and instead applied a fixed,
// hard coded 4K dictionary. This issue went undetected as it was fine for binary data
// and small text files. However, large dense raw text files being imploded using
// pkzip, commonly applied a sliding dictionary and subsequently would be scrambled
// upon being exploded using this package.
//
// In 2020, Jason Summers authored a collection of public domain libraries named [oldunzip].
// In-depth [information] on Implode was authored by Hans Wennborg in 2021,
// who programmed the public domain [implode.c].
//
// [oldunzip]: https://github.com/jsummers/oldunzip
// [information]: https://www.hanshq.net/zip2.html#implode
// [implode.c]: https://www.hanshq.net/files/hwzip/implode.c
//
//nolint:gochecknoglobals
package explode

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

var (
	ErrHeader = errors.New("explode: corrupt tree header")
	ErrStream = errors.New("explode: corrupt compressed stream")
)

const Explode uint16 = 6 // Method 6: Implode/Explode

const (
	dict4K = 4_096 // 4 KB sliding dictionary size
	dict8K = 8_192 // 8 KB sliding dictionary size

	literalCount = 256 // number of literal symbols
	lengthCount  = 64  // number of length symbols
	distCount    = 64  // number of distance symbols

	twoTrees   = 2 // length and distance trees only
	threeTrees = 3 // literal, length, and distance trees

	byteBits = 8 // bits per byte
	dist4K   = 6 // low distance bits for 4 KB dictionary
	dist8K   = 7 // low distance bits for 8 KB dictionary

	minMatch2 = 2 // minimum match length with two trees
	minMatch3 = 3 // minimum match length with three trees

	maxCodeLen = 16 // maximum Shannon-Fano code length in bits
	maxLenSym  = 63 // length symbol that triggers an extra byte

	nibbleMask = 0x0F // low 4-bit mask for packed tree entries
	countShift = 4    // bit shift for repeat count in packed tree entries

	byteMask = 0xFF

	zipSig      = 0x04034b50 // local file header signature
	headerLen   = 30         // local file header length in bytes
	flagOff     = 6          // general purpose bit flag offset
	nameOff     = 26         // filename length offset
	extraOff    = 28         // extra field length offset
	flagDict8K  = 1 << 1     // bit flag for 8 KB dictionary
	flag3Trees  = 1 << 2     // bit flag for three trees
	maxNameLen  = 65_535     // maximum filename length
	maxExtraLen = 65_535     // maximum extra field length
	maxLookback = headerLen + maxNameLen + maxExtraLen
)

var registerOnce sync.Once

// Register registers the [Explode] decompressor globally with [archive/zip].
func Register() {
	registerOnce.Do(func() {
		zip.RegisterDecompressor(Explode, newDecompressor)
	})
}

// explode holds the decoder state and Shannon-Fano trees for an Explode stream.
type explode struct {
	r io.ByteReader

	bitBuf     uint32 // bit buffer for reading variable-width codes
	bitCount   uint   // number of unread bits in bitBuf
	dictionary int    // sliding dictionary size in bytes
	treeCount  int    // number of Shannon-Fano trees: 2 or 3
	position   int    // current write position in window

	remainder int // remaining bytes in the current match copy
	distance  int // distance back into window for the current match

	literals  *sfTree // optional literal tree used in 3-tree mode
	lengths   *sfTree // match length tree
	distances *sfTree // match distance tree

	window [dict8K]byte // sliding dictionary buffer
	parsed bool         // whether tree headers have been parsed
	err    error
}

func newDecompressor(r io.Reader) io.ReadCloser {
	return newReader(r, 0, 0)
}

// findFlags reads the zip local file header to recover the dictionary size and tree count.
func findFlags(r io.Reader) (dictSize, trees int, ok bool) { //nolint:nonamedreturns
	sr, ok := any(r).(interface {
		Outer() (io.ReaderAt, int64, int64)
	})
	if !ok {
		return 0, 0, false
	}
	outer, off, _ := sr.Outer()
	if outer == nil || off < headerLen {
		return 0, 0, false
	}

	size := min(off, maxLookback)
	buf := make([]byte, size)
	start := off - size
	n, err := outer.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, 0, false
	}
	buf = buf[:n]

	for i := len(buf) - headerLen; i >= 0; i-- {
		sig := binary.LittleEndian.Uint32(buf[i : i+4])
		if sig != zipSig {
			continue
		}

		fname := int64(binary.LittleEndian.Uint16(buf[i+nameOff : i+nameOff+2]))
		extra := int64(binary.LittleEndian.Uint16(buf[i+extraOff : i+extraOff+2]))
		offset := start + int64(i)
		if offset+headerLen+fname+extra != off {
			continue
		}

		flags := binary.LittleEndian.Uint16(buf[i+flagOff : i+flagOff+2])
		dictSize := dict4K
		if flags&flagDict8K != 0 {
			dictSize = dict8K
		}
		treeCount := twoTrees
		if flags&flag3Trees != 0 {
			treeCount = threeTrees
		}
		return dictSize, treeCount, true
	}

	return 0, 0, false
}

// zipFlags returns the dictionary size and tree count, filling in any missing
// zero values from the zip local file header.
func zipFlags(r io.Reader, size, trees int) (int, int) {
	if size > 0 && trees > 0 {
		return size, trees
	}

	d, t, ok := findFlags(r)
	if !ok {
		return size, trees
	}

	if size <= 0 {
		size = d
	}
	if trees <= 0 {
		trees = t
	}
	return size, trees
}

// newReader returns an [io.ReadCloser] that decompresses a ZIP Implode stream.
// If size is 0, it defaults to 4096 bytes. If trees is 0, it is detected from the stream.
func newReader(r io.Reader, size, trees int) io.ReadCloser {
	size, trees = zipFlags(r, size, trees)

	br, ok := r.(io.ByteReader)
	if !ok {
		br = bufio.NewReader(r)
	}

	if size <= 0 {
		size = dict4K
	}

	return &explode{
		r:          br,
		bitBuf:     0,
		bitCount:   0,
		dictionary: size,
		treeCount:  trees,
		position:   0,
		remainder:  0,
		distance:   0,
		literals:   nil,
		lengths:    nil,
		distances:  nil,
		window:     [dict8K]byte{},
		parsed:     false,
		err:        nil,
	}
}

func (e *explode) Close() error {
	return nil
}

// Read decompresses data into p and returns the number of bytes.
func (e *explode) Read(p []byte) (int, error) {
	err := e.init()
	if err != nil {
		return 0, err
	}

	var n int
	for n < len(p) {
		if e.remainder > 0 {
			n = e.pending(p, n)
			continue
		}

		bit, err := e.code(1)
		if err != nil {
			if n > 0 && errors.Is(err, io.EOF) {
				return n, nil
			}
			return n, err
		}

		if bit == 0 {
			err := e.match()
			if err != nil {
				return n, err
			}
			continue
		}

		b, err := e.literal()
		if err != nil {
			return n, err
		}
		e.window[e.position] = b
		e.position = (e.position + 1) % e.dictionary
		p[n] = b
		n++
	}

	return n, nil
}

// pending copies the next repeated byte into p[n] and returns n + 1.
func (e *explode) pending(p []byte, n int) int {
	copyPos := (e.position - e.distance - 1) % e.dictionary
	if copyPos < 0 {
		copyPos += e.dictionary
	}
	b := e.window[copyPos]
	e.window[e.position] = b
	e.position = (e.position + 1) % e.dictionary

	p[n] = b
	e.remainder--
	return n + 1
}

// literal reads and returns the next single byte.
func (e *explode) literal() (byte, error) {
	if e.treeCount == threeTrees {
		val, err := e.literals.decode(e)
		if err != nil {
			return 0, err
		}
		return byte(val & byteMask), nil
	}

	lit, err := e.code(byteBits)
	if err != nil {
		return 0, err
	}

	return byte(lit & byteMask), nil
}

// match reads the distance and length for the next repeated sequence.
func (e *explode) match() error {
	bits := uint(dist4K)
	if e.dictionary == dict8K {
		bits = dist8K
	}

	lowDist, err := e.code(bits)
	if err != nil {
		return err
	}

	highDist, err := e.distances.decode(e)
	if err != nil {
		return err
	}

	distance := int((uint32(highDist) << bits) | lowDist)

	length, err := e.length()
	if err != nil {
		return err
	}

	e.remainder = length
	e.distance = distance
	return nil
}

// length reads and returns the byte count for the current repeated sequence.
func (e *explode) length() (int, error) {
	val, err := e.lengths.decode(e)
	if err != nil {
		return 0, err
	}

	length := int(val)
	if length == maxLenSym {
		extra, err := e.code(byteBits)
		if err != nil {
			return 0, err
		}
		length += int(extra)
	}

	if e.treeCount == threeTrees {
		return length + minMatch3, nil
	}

	return length + minMatch2, nil
}

func (e *explode) init() error {
	if e.parsed {
		return e.err
	}
	e.parsed = true

	count, err := e.treeLength()
	if err != nil {
		const format = "explode: could not decode the tree length: %w"
		e.err = fmt.Errorf(format, err)
		return e.err
	}

	if e.treeCount != 0 {
		e.err = e.initTrees(count)
		return e.err
	}

	switch len(count) {
	case literalCount:
		e.treeCount = threeTrees
	case lengthCount:
		e.treeCount = twoTrees
	default:
		const format = "explode: unrecognized tree length %d: %w"
		e.err = fmt.Errorf(format, len(count), ErrHeader)
		return e.err
	}

	e.err = e.initTrees(count)
	return e.err
}

// initTrees builds the literal, length, and distance trees from the header lengths.
func (e *explode) initTrees(count []uint8) error {
	lengths := count
	if e.treeCount == threeTrees {
		var err error
		e.literals, err = newTree(lengths, literalCount)
		if err != nil {
			return err
		}

		lengths, err = e.treeLength()
		if err != nil {
			return err
		}
	}

	var err error
	e.lengths, err = newTree(lengths, lengthCount)
	if err != nil {
		return err
	}

	distances, err := e.treeLength()
	if err != nil {
		return err
	}

	e.distances, err = newTree(distances, distCount)
	return err
}

// treeLength reads a packed list of code bit lengths for one tree.
func (e *explode) treeLength() ([]uint8, error) {
	code, err := e.code(byteBits)
	if err != nil {
		return nil, err
	}
	codes := int(code) + 1

	var lengths []uint8
	for range codes {
		b, err := e.code(byteBits)
		if err != nil {
			return nil, err
		}

		count := int((b>>countShift)&nibbleMask) + 1
		length := uint8((b & nibbleMask) + 1)

		for range count {
			lengths = append(lengths, length)
		}
	}

	return lengths, nil
}

// code reads and returns the next n bits from the stream.
func (e *explode) code(n uint) (uint32, error) {
	for e.bitCount < n {
		b, err := e.r.ReadByte()
		if err != nil {
			return 0, err //nolint:wrapcheck // allow for io.eof
		}

		e.bitBuf |= uint32(b) << e.bitCount
		e.bitCount += byteBits
	}

	mask := uint32((1 << n) - 1)
	val := e.bitBuf & mask
	e.bitBuf >>= n
	e.bitCount -= n

	return val, nil
}

// node is a single entry in a lookup tree.
type node struct {
	left   int16 // next node for a 0 bit, or -1 if empty
	right  int16 // next node for a 1 bit, or -1 if empty
	symbol int16 // decoded value, or -1 if not a leaf
}

// sfTree is a Shannon-Fano lookup tree built from code bit lengths.
type sfTree struct {
	nodes []node
}

// newTree checks the symbol count and builds a lookup tree from lengths.
func newTree(lengths []uint8, expectedSymbols int) (*sfTree, error) {
	length := len(lengths)
	if length != expectedSymbols {
		const format = "explode: expected %d but got %d symbols: %w"
		return nil, fmt.Errorf(format, expectedSymbols, length, ErrHeader)
	}

	tree := &sfTree{
		nodes: []node{{left: -1, right: -1, symbol: -1}},
	}

	var count [maxCodeLen + 1]int
	for _, l := range lengths {
		if l > 0 && l <= maxCodeLen {
			count[l]++
		}
	}

	var code [maxCodeLen + 1]uint32
	var n uint32
	for bits := 1; bits <= maxCodeLen; bits++ {
		n = (n + uint32(count[bits-1]&math.MaxInt32)) << 1
		code[bits] = n
	}

	for symbol, length := range lengths {
		if length > 0 && length <= maxCodeLen {
			tree.insert(uint16(symbol), length, code[length])
			code[length]++
		}
	}

	return tree, nil
}

// insert adds a symbol to the lookup tree along the path given by code.
func (t *sfTree) insert(symbol uint16, length uint8, code uint32) {
	idx := 0
	none := node{-1, -1, -1}
	for i := int(length) - 1; i >= 0; i-- {
		next := &t.nodes[idx].right
		if (code>>uint(i))&1 == 0 {
			next = &t.nodes[idx].left
		}
		if *next == -1 {
			*next = int16(len(t.nodes) & math.MaxInt16)
			t.nodes = append(t.nodes, none)
		}
		idx = int(*next)
	}

	t.nodes[idx].symbol = int16(symbol & math.MaxInt16)
}

// decode reads bits from ir and walks the tree to return the next symbol.
func (t *sfTree) decode(ir *explode) (uint16, error) {
	idx := 0
	for t.nodes[idx].symbol < 0 {
		bit, err := ir.code(1)
		if err != nil {
			return 0, err
		}

		if bit == 1 {
			idx = int(t.nodes[idx].left)
		} else {
			idx = int(t.nodes[idx].right)
		}

		if idx < 0 || idx >= len(t.nodes) {
			return 0, ErrStream
		}
	}

	return uint16(t.nodes[idx].symbol), nil
}
