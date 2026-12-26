package lha

import (
	"io"
	"math"
)

const (
	// Dictionary bit widths by method.
	lh4Bits = 12
	lh5Bits = 13
	lh6Bits = 15
	lh7Bits = 16

	// Table sizes and symbol limits.
	charSymbols = 510             // 256 literals + 254 match lengths
	codeSymbols = 19              // symbols in the code-length and position tables
	treeCap     = 2 * charSymbols // maximum nodes in the fallback binary tree
	maxCodeLen  = 16              // maximum Huffman code length in bits
	blockBits   = 16              // bit width of a block symbol count
	threshold   = 3               // minimum match length

	// Table lookup and header bit widths.
	charBits     = 9  // bit width of the character table count
	codeBits     = 5  // bit width of the code-length table count
	posBitsSmall = 4  // position table bit width for lh4 and lh5
	posBitsLarge = 5  // position table bit width for lh6 and lh7
	charLookup   = 12 // direct lookup bits for the character table
	posLookup    = 8  // direct lookup bits for the code-length and position tables

	// Code-length run encoding.
	lenInitBits = 3  // initial bit width for reading a code length
	lenExtMark  = 7  // value indicating extra 1-bits extend the length
	lenSkipAt   = 3  // index where a zero-length skip count follows
	lenSkipBits = 2  // bit width of the code-length skip count
	charSkipMax = 2  // highest symbol that encodes a run of zero lengths
	skip1Bits   = 4  // bit width of a medium zero-length run
	skip1Bias   = 3  // base length for a medium zero-length run
	skip2Bias   = 20 // base length for a long zero-length run
)

// table stores a static Huffman lookup table and fallback binary tree.
type table struct {
	bits    uint     // number of bits used to index the direct lookup table
	symbols int      // number of valid symbols in this table
	codes   []uint16 // direct lookup table for short codes
	left    []uint16 // left child links for codes longer than tableBits
	right   []uint16 // right child links for codes longer than tableBits
	lengths []byte   // bit length of each symbol
}

// newHuffman allocates a Huffman table for up to maximum symbols.
func newHuffman(maximum int, bits uint) table {
	return table{
		bits:    bits,
		symbols: 0,
		codes:   make([]uint16, 1<<bits),
		left:    make([]uint16, treeCap),
		right:   make([]uint16, treeCap),
		lengths: make([]byte, maximum),
	}
}

// fill sets every entry in the table to return symbol and clears the bit lengths.
func (h *table) fill(symbols int, symbol uint16) {
	h.symbols = symbols
	clear(h.lengths[:symbols])
	for i := range h.codes {
		h.codes[i] = symbol
	}
}

// build populates the lookup table and fallback tree from symbol bit lengths.
func (h *table) build(symbols int, lengths []byte) error {
	h.symbols = symbols
	var count [maxCodeLen + 1]uint16
	for i := range symbols {
		l := lengths[i]
		if l > maxCodeLen {
			return ErrCorrupt
		}
		count[l]++
	}

	var start [maxCodeLen + 2]uint32
	for i := 1; i <= maxCodeLen; i++ {
		start[i+1] = start[i] + (uint32(count[i]) << (maxCodeLen - i))
	}
	if start[maxCodeLen+1] != 1<<maxCodeLen {
		return ErrCorrupt
	}

	shift := maxCodeLen - h.bits
	var weight [maxCodeLen + 1]uint32
	for i := uint(1); i <= h.bits; i++ {
		start[i] >>= shift
		weight[i] = 1 << (h.bits - i)
	}
	for i := h.bits + 1; i <= maxCodeLen; i++ {
		weight[i] = 1 << (maxCodeLen - i)
	}

	clear(h.codes)
	copy(h.lengths[:symbols], lengths[:symbols])

	free := uint16(min(max(symbols, 0), math.MaxUint16))
	for ch := range symbols {
		length := uint(lengths[ch])
		if length == 0 {
			continue
		}
		next := start[length] + weight[length]
		err := h.insert(uint16(ch), length, start[length], next, shift, &free)
		if err != nil {
			return err
		}
		start[length] = next
	}

	return nil
}

// insert places symbol into the direct lookup table or fallback binary tree.
func (h *table) insert(symbol uint16, length uint, code, next uint32, shift uint, free *uint16) error {
	if length <= h.bits {
		for i := code; i < next; i++ {
			if int(i) >= len(h.codes) {
				return ErrCorrupt
			}
			h.codes[i] = symbol
		}
		return nil
	}

	mask := uint32(1 << (maxCodeLen - 1 - h.bits))
	bits := code
	node := &h.codes[bits>>shift]
	for range length - h.bits {
		if *node == 0 {
			if int(*free) >= len(h.left) {
				return ErrCorrupt
			}
			h.left[*free] = 0
			h.right[*free] = 0
			*node = *free
			*free++
		}
		branch := h.left
		if (bits & mask) != 0 {
			branch = h.right
		}
		node = &branch[*node]
		bits <<= 1
	}
	*node = symbol
	return nil
}

// decode reads the next symbol from br.
func (h *table) decode(br *bitReader) (uint16, error) {
	symbol := h.codes[br.peek(h.bits)]
	if int(symbol) < h.symbols {
		br.skip(uint(h.lengths[symbol]))
		return symbol, nil
	}

	br.skip(h.bits)
	for int(symbol) >= h.symbols {
		if int(symbol) >= len(h.left) {
			return 0, ErrCorrupt
		}
		branch := h.left
		if br.read(1) != 0 {
			branch = h.right
		}
		symbol = branch[symbol]
	}
	return symbol, nil
}

// staticDecoder holds the bit reader and Huffman tables for lh4 to lh7 streams.
type staticDecoder struct {
	br         *bitReader        // input bit stream
	code       table             // code-length lookup table
	character  table             // literal and match-length lookup table
	position   table             // match position lookup table
	positions  [codeSymbols]byte // bit lengths for code and position
	characters [charSymbols]byte // bit lengths for character
}

// newStaticDecoder initializes a decoder for static Huffman LHA streams.
func newStaticDecoder(r io.Reader) *staticDecoder {
	return &staticDecoder{
		br:         newBitReader(r),
		code:       newHuffman(codeSymbols, posLookup),
		character:  newHuffman(charSymbols, charLookup),
		position:   newHuffman(codeSymbols, posLookup),
		positions:  [codeSymbols]byte{},
		characters: [charSymbols]byte{},
	}
}

// lengths reads a code-length or position Huffman table into dst.
func (d *staticDecoder) lengths(dst *table, limit int, bits uint, skipAt int) error {
	if dst == nil {
		return ErrCorrupt
	}
	count := int(d.br.read(bits))
	if count == 0 {
		symbol := d.br.read(bits)
		if int(symbol) >= limit {
			return ErrCorrupt
		}
		dst.fill(limit, symbol)
		return nil
	}

	if count > limit {
		return ErrCorrupt
	}
	clear(d.positions[:limit])
	for i := 0; i < count; {
		length, err := d.codeLen()
		if err != nil {
			return err
		}
		d.positions[i] = byte(min(max(length, 0), math.MaxUint8))
		i++
		if i == skipAt {
			skip := int(d.br.read(lenSkipBits))
			i = min(i+skip, limit)
		}
	}

	return dst.build(limit, d.positions[:limit])
}

// codeLen reads one code length from the stream.
func (d *staticDecoder) codeLen() (int, error) {
	length := int(d.br.read(lenInitBits))
	if length != lenExtMark {
		return length, nil
	}
	for d.br.read(1) != 0 {
		length++
		if length > maxCodeLen {
			return 0, ErrCorrupt
		}
	}
	return length, nil
}

// charLens reads the literal and match-length Huffman table.
func (d *staticDecoder) charLens() error {
	count := int(d.br.read(charBits))
	if count > charSymbols {
		return ErrCorrupt
	}
	if count == 0 {
		symbol := d.br.read(charBits)
		if int(symbol) >= charSymbols {
			return ErrCorrupt
		}
		d.character.fill(charSymbols, symbol)
		return nil
	}

	clear(d.characters[:])
	for i := 0; i < count; {
		symbol, err := d.code.decode(d.br)
		if err != nil {
			return err
		}
		if symbol > charSkipMax {
			symbol = min(max(symbol, 0), math.MaxUint8)
			d.characters[i] = byte(symbol - charSkipMax)
			i++
			continue
		}
		var skip int
		switch symbol {
		case 0:
			skip = 1
		case 1:
			skip = int(d.br.read(skip1Bits)) + skip1Bias
		default:
			skip = int(d.br.read(charBits)) + skip2Bias
		}
		i = min(i+skip, charSymbols)
	}

	return d.character.build(charSymbols, d.characters[:])
}

// block reads the next block size and rebuilds the block's Huffman tables.
func (d *staticDecoder) block(limit int, bits uint) (int, error) {
	blockSize := int(d.br.read(blockBits))
	if blockSize == 0 {
		return 0, nil
	}

	err := d.lengths(&d.code, codeSymbols, codeBits, lenSkipAt)
	if err != nil {
		return 0, err
	}

	err = d.charLens()
	if err != nil {
		return 0, err
	}

	err = d.lengths(&d.position, limit, bits, -1)
	if err != nil {
		return 0, err
	}

	return blockSize, nil
}

// distance returns the match distance read from the position table.
func (d *staticDecoder) distance() (int, error) {
	pos, err := d.position.decode(d.br)
	if err != nil {
		return 0, err
	}
	switch pos {
	case 0:
		return 0, nil
	case 1:
		return 1, nil
	default:
		return (1 << (pos - 1)) + int(d.br.read(uint(pos-1))), nil
	}
}

// copyMatch copies length bytes from window starting distance bytes back into dst.
func copyMatch(dst, window []byte, pos, distance, length, size int) ([]byte, int) {
	mask := len(window) - 1
	for range length {
		if len(dst) >= size {
			break
		}
		b := window[(pos-distance-1)&mask]
		dst = append(dst, b)
		window[pos] = b
		pos = (pos + 1) & mask
	}
	return dst, pos
}

// static decompresses an LHA lh4, lh5, lh6, or lh7 stream of expected length size.
func static(r io.Reader, size int, dictionary uint) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}

	limit := int(dictionary + 1)
	bits := uint(posBitsSmall)
	if dictionary > lh5Bits {
		bits = posBitsLarge
	}

	winSize := 1 << dictionary
	mask := winSize - 1
	window := make([]byte, winSize)
	pos := 0

	decoder := newStaticDecoder(r)
	dst := make([]byte, 0, min(size, preCap))

	var blockSize int
	for len(dst) < size {
		if blockSize == 0 {
			var err error
			blockSize, err = decoder.block(limit, bits)
			if err != nil {
				return nil, err
			}
			if blockSize == 0 {
				break
			}
		}
		blockSize--

		symbol, err := decoder.character.decode(decoder.br)
		if err != nil {
			return nil, err
		}
		if decoder.br.pastEOF {
			return nil, io.ErrUnexpectedEOF
		}
		if symbol < literals {
			b := byte(symbol)
			dst = append(dst, b)
			window[pos] = b
			pos = (pos + 1) & mask
			continue
		}

		distance, err := decoder.distance()
		if err != nil {
			return nil, err
		}
		if decoder.br.pastEOF {
			return nil, io.ErrUnexpectedEOF
		}
		dst, pos = copyMatch(dst, window, pos, distance, int(symbol)-literals+threshold, size)
	}

	return dst, nil
}
