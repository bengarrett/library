//nolint:gochecknoglobals
package lzx

import (
	"fmt"
	"io"
	"math"
)

const (
	// Sliding window used for match back-references.
	windowSize = 65536
	windowMask = windowSize - 1

	// Symbol table sizes.
	preSymbols = 20  // pre-code alphabet size
	litSymbols = 768 // literal and match alphabet size
	posSlots   = 32  // offset slot count

	// Fast lookup table bit widths.
	preTableBits = 6
	litTableBits = 12
	posTableBits = 7

	// Block compression types.
	modeRaw      = 1 // raw uncompressed bytes
	modeVerbatim = 2 // Huffman codes without aligned offsets
	modeAligned  = 3 // Huffman codes with aligned offset table

	// Common bit widths and masks.
	byteBits = 8
	wordBits = 16
	byteMask = 0xFF

	// Huffman table packing and fallback tree settings.
	lenMask  = 0x1F  // masks code length field
	symMask  = 0x7FF // masks symbol field
	lenShift = 11    // bit offset of code length inside an entry
	leafBias = 2     // offsets negative leaf markers from -1
	treeCap  = 64    // initial capacity of the fallback tree slices

	// Literal and match decoding fields.
	litCount      = 256 // number of single-byte literals
	posSlotMask   = 31  // masks match position slot
	lenSlotShift  = 5   // bit offset of length slot
	lenSlotMask   = 15  // masks match length slot
	minMatchLen   = 3   // minimum bytes copied by a match
	blockTypeBits = 3   // bits used to store block type
	alignedBits   = 3   // low offset bits stored in aligned table

	// Delta-encoded code length run symbols.
	deltaMod   = 17 // modulus for delta length updates
	zeroShort  = 17 // short run of zero lengths
	zeroLong   = 18 // long run of zero lengths
	repeatPrev = 19 // repeated non-zero length run
	lenBits    = 4  // bits per pre-code length
	longBits   = 6  // extra bits for long zero runs
)

// extras holds how many extra bits to read for each LZX slot.
var extras = [...]uint8{
	0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
	7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
}

// base holds the starting offset or length for each LZX slot.
var base = [...]uint32{
	0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192,
	256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288,
	16384, 24576, 32768, 49152,
}

// bitReader reads bits one small chunk at a time from 16-bit big-endian words,
// lowest bit first, as used by Amiga LZX files.
type bitReader struct {
	data    []byte // packed input bytes
	pos     int    // next unread byte index in data
	buf     uint32 // bits already loaded and waiting to be read
	bits    int    // number of unread bits currently in buf
	pastEOF bool   // true once read or skip consumes past available bits
}

func newBitReader(data []byte) *bitReader {
	return &bitReader{
		data:    data,
		pos:     0,
		buf:     0,
		bits:    0,
		pastEOF: false,
	}
}

// ensure loads more bytes until at least n bits are ready to read.
func (b *bitReader) ensure(n int) {
	for b.bits < n && b.pos < len(b.data) {
		var word uint16
		if b.pos+1 < len(b.data) {
			word = (uint16(b.data[b.pos]) << byteBits) | uint16(b.data[b.pos+1])
			b.pos += 2
		} else {
			word = uint16(b.data[b.pos]) << byteBits
			b.pos++
		}
		b.buf |= uint32(word) << b.bits
		b.bits += 16
	}
}

// read returns the next n bits from the input.
func (b *bitReader) read(n int) uint32 {
	if n == 0 {
		return 0
	}
	if b.bits < n {
		b.ensure(n)
	}
	if b.bits < n {
		b.pastEOF = true
		b.bits = 0
		b.buf = 0
		return 0
	}
	v := b.buf & ((1 << n) - 1)
	b.buf >>= n
	b.bits -= n
	return v
}

func (b *bitReader) skip(n int) {
	if b.bits < n {
		b.pastEOF = true
		b.bits = 0
		b.buf = 0
		return
	}
	b.buf >>= n
	b.bits -= n
}

// huffman is a canonical Huffman lookup table for LSB first bitstreams.
type huffman struct {
	tableBits int      // bit width used by the fast lookup table
	table     []uint16 // fast lookup entries packing symbol and length
	maxLen    int      // longest code length in this table
	left      []int    // zero-bit branch nodes for codes longer than tableBits
	right     []int    // one-bit branch nodes for codes longer than tableBits
}

// table builds a Huffman lookup table from a slice of code lengths.
func table(lens []byte, tableBits int) (*huffman, error) {
	n := len(lens)
	var count [17]uint32
	maxLen := 0
	for _, l := range lens {
		if l > wordBits {
			return nil, ErrCorrupt
		}
		if l > 0 {
			count[l]++
			if int(l) > maxLen {
				maxLen = int(l)
			}
		}
	}

	size := 1 << tableBits
	t := &huffman{
		tableBits: tableBits,
		table:     make([]uint16, size),
		maxLen:    maxLen,
		left:      nil,
		right:     nil,
	}

	if maxLen == 0 {
		return t, nil
	}

	next, err := canonicalStarts(count, maxLen)
	if err != nil {
		return nil, err
	}

	for symbol := range n {
		length := int(lens[symbol])
		if length == 0 {
			continue
		}
		c := next[length]
		next[length]++
		reverse := reverseBits(c, length)

		if length <= tableBits {
			step := 1 << length
			val := uint16(symbol&symMask) | uint16((length&lenMask)<<lenShift)
			for idx := int(reverse); idx < size; idx += step {
				t.table[idx] = val
			}
			continue
		}
		err = t.longer(symbol, length, reverse)
		if err != nil {
			return nil, err
		}
	}

	return t, nil
}

// canonicalStarts computes starting canonical codes and rejects oversubscribed trees.
func canonicalStarts(count [17]uint32, maxLen int) ([17]uint32, error) {
	var next [17]uint32
	code := uint32(0)
	for i := 1; i <= maxLen; i++ {
		code = (code + count[i-1]) << 1
		if count[i] > (uint32(1)<<i)-code {
			return next, ErrCorrupt
		}
		next[i] = code
	}
	return next, nil
}

// longer adds a code longer than tableBits to the fallback binary tree.
func (t *huffman) longer(symbol, length int, reverse uint32) error {
	if t.left == nil {
		t.left = make([]int, 1, treeCap)
		t.right = make([]int, 1, treeCap)
		t.left[0] = -1
		t.right[0] = -1
	}

	// walk the fallback tree one bit at a time for codes
	node := 0
	for bit := range length {
		branch := &t.left
		if (reverse>>bit)&1 == 1 {
			branch = &t.right
		}
		next := (*branch)[node]
		if next < -1 {
			return ErrCorrupt
		}
		if next == -1 {
			next = len(t.left)
			t.left = append(t.left, -1)
			t.right = append(t.right, -1)
			(*branch)[node] = next
		}
		node = next
	}
	t.left[node] = -(symbol + leafBias)
	t.right[node] = -(symbol + leafBias)
	return nil
}

// reverseBits flips the lowest length bits of code end to end.
func reverseBits(code uint32, length int) uint32 {
	var r uint32
	for range length {
		r = (r << 1) | (code & 1)
		code >>= 1
	}
	return r
}

// decode reads the next Huffman symbol from br.
func (t *huffman) decode(br *bitReader) (int, error) {
	if t.maxLen == 0 {
		return 0, ErrCorrupt
	}
	if br.bits < t.tableBits {
		br.ensure(t.tableBits)
	}
	idx := br.buf & ((1 << t.tableBits) - 1)
	entry := t.table[idx]
	if entry != 0 {
		l := int(entry >> lenShift)
		sym := int(entry & symMask)
		if br.bits < l {
			br.ensure(l)
		}
		br.skip(l)
		return sym, nil
	}

	if t.left == nil {
		return 0, ErrCorrupt
	}

	// walk the fallback tree one bit at a time for codes longer than tableBits
	node := 0
	for range t.maxLen {
		bit := br.read(1)
		if bit == 0 {
			node = t.left[node]
		} else {
			node = t.right[node]
		}
		if node == -1 {
			return 0, ErrCorrupt
		}
		if t.left[node] < -1 {
			return -t.left[node] - leafBias, nil
		}
	}
	return 0, ErrCorrupt
}

// decoder keeps track of the sliding window, lookup tables, and current block while unpacking LZX data.
type decoder struct {
	br        *bitReader       // reads bits from the packed stream
	window    [windowSize]byte // recent output bytes used for back-references
	winPos    int              // current write position inside the window
	litLens   [litSymbols]byte // code lengths for literal and match symbols
	litTable  *huffman         // lookup table for literal and match symbols
	posTable  *huffman         // lookup table for aligned block positions
	lastOff   uint32           // most recent match offset
	blockType int              // compression type of the current block
	blockRem  int              // bytes left to decode in the current block
}

func newDecoder(data []byte) *decoder {
	return &decoder{
		br:        newBitReader(data),
		window:    [windowSize]byte{},
		winPos:    0,
		litLens:   [litSymbols]byte{},
		litTable:  nil,
		posTable:  nil,
		lastOff:   1,
		blockType: 0,
		blockRem:  0,
	}
}

// header reads the type, length, and lookup tables for the next compressed block.
func (d *decoder) header() error {
	d.blockType = int(d.br.read(blockTypeBits))
	d.posTable = nil

	if d.blockType == modeAligned {
		var posLens [8]byte
		for i := range posLens {
			posLens[i] = byte(d.br.read(alignedBits) & byteMask)
		}
		var err error
		d.posTable, err = table(posLens[:], posTableBits)
		if err != nil {
			return err
		}
	}

	b0 := d.br.read(byteBits)
	b1 := d.br.read(byteBits)
	b2 := d.br.read(byteBits)
	d.blockRem = int((b0 << wordBits) | (b1 << byteBits) | b2)

	switch d.blockType {
	case modeRaw:
		return nil
	case modeVerbatim, modeAligned:
		err := d.literalLengths()
		if err != nil {
			return err
		}
		d.litTable, err = table(d.litLens[:], litTableBits)
		return err
	default:
		return fmt.Errorf("lzx unknown block type %d: %w", d.blockType, ErrCorrupt)
	}
}

// literalLengths loads the code lengths for both literal bytes and match symbols.
func (d *decoder) literalLengths() error {
	err := d.deltaLengths(d.litLens[0:litCount], 1)
	if err != nil {
		return err
	}

	return d.deltaLengths(d.litLens[litCount:litSymbols], 0)
}

// deltaLengths builds a pre-code table and updates dst with delta encoded lengths.
func (d *decoder) deltaLengths(dst []byte, fix int) error {
	var lens [preSymbols]byte
	for i := range lens {
		lens[i] = byte(d.br.read(lenBits) & byteMask)
	}
	table, err := table(lens[:], preTableBits)
	if err != nil {
		return err
	}

	for i := 0; i < len(dst); {
		sym, err := table.decode(d.br)
		if err != nil {
			return err
		}

		switch sym {
		case zeroShort:
			run := int(d.br.read(lenBits)) + minMatchLen + fix
			i = fill(dst, 0, i, run)
		case zeroLong:
			run := int(d.br.read(longBits-fix)) + repeatPrev + fix
			i = fill(dst, 0, i, run)
		case repeatPrev:
			run := int(d.br.read(1)) + minMatchLen + fix
			sym2, err := table.decode(d.br)
			if err != nil {
				return err
			}
			i = fill(dst, deltaLen(dst[i], sym2), i, run)
		default:
			dst[i] = deltaLen(dst[i], sym)
			i++
		}
	}

	return nil
}

// deltaLen applies a single LZX modulo-17 delta symbol to a previous code length.
func deltaLen(prev byte, sym int) byte {
	return byte(((int(prev) + deltaMod - sym) % deltaMod) & byteMask)
}

// fill writes val into dst up to count times starting at pos and returns the new position.
func fill(dst []byte, val byte, pos, count int) int {
	for range count {
		if pos >= len(dst) {
			break
		}
		dst[pos] = val
		pos++
	}
	return pos
}

// decode unpacks up to total bytes from the compressed LZX stream.
func (d *decoder) decode(total int) ([]byte, error) {
	out := make([]byte, 0, min(total, maxInitCap))

	for len(out) < total {
		if d.blockRem <= 0 {
			err := d.header()
			if err != nil {
				return nil, err
			}
			if d.blockRem <= 0 {
				return nil, ErrCorrupt
			}
		}

		if d.blockType == modeRaw {
			out = d.copyRaw(out, total)
			if d.br.pastEOF {
				return nil, io.ErrUnexpectedEOF
			}
			continue
		}

		sym, err := d.litTable.decode(d.br)
		if err != nil {
			return nil, err
		}
		if d.br.pastEOF {
			return nil, io.ErrUnexpectedEOF
		}
		if sym < litCount {
			out = d.emitByte(out, byte(sym&byteMask))
			d.blockRem--
			continue
		}

		out, err = d.copyMatch(out, sym, total)
		if err != nil {
			return nil, err
		}
		if d.br.pastEOF {
			return nil, io.ErrUnexpectedEOF
		}
	}

	return out, nil
}

// copyRaw copies bytes directly from an uncompressed block into the window and out.
func (d *decoder) copyRaw(out []byte, limit int) []byte {
	n := min(d.blockRem, limit-len(out))
	for range n {
		b := byte(d.br.read(byteBits) & byteMask)
		if d.br.pastEOF {
			break
		}
		out = d.emitByte(out, b)
	}
	d.blockRem -= n
	return out
}

// emitByte records a decoded byte in the sliding window and appends it to out.
func (d *decoder) emitByte(out []byte, b byte) []byte {
	d.window[d.winPos] = b
	d.winPos = (d.winPos + 1) & windowMask
	return append(out, b)
}

// copyMatch copies a repeated run of bytes from earlier in the output window.
func (d *decoder) copyMatch(out []byte, symbol, limit int) ([]byte, error) {
	// match symbols start right after the 256 literal bytes
	match := symbol - litCount
	posSlot := match & posSlotMask
	extraBits := int(extras[posSlot])
	offset := base[posSlot]

	if d.blockType == modeAligned && extraBits >= alignedBits {
		high := d.br.read(extraBits - alignedBits)
		low, err := d.posTable.decode(d.br)
		if err != nil {
			return nil, err
		}
		if low < 0 || low > math.MaxUint32 {
			return nil, ErrCorrupt
		}
		offset += (high << alignedBits) + uint32(low)
	} else {
		offset += d.br.read(extraBits)
		if offset == 0 {
			offset = d.lastOff
		}
	}
	d.lastOff = offset

	lenSlot := (match >> lenSlotShift) & lenSlotMask
	length := int(base[lenSlot]) + minMatchLen + int(d.br.read(int(extras[lenSlot])))

	if offset == 0 || offset > windowSize {
		return nil, ErrCorrupt
	}

	copyPos := (d.winPos - int(offset)) & windowMask
	for range length {
		b := d.window[copyPos]
		copyPos = (copyPos + 1) & windowMask
		d.window[d.winPos] = b
		d.winPos = (d.winPos + 1) & windowMask
		if len(out) < limit {
			out = append(out, b)
		}
	}
	d.blockRem -= length
	return out, nil
}
