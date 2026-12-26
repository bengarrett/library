package arj

import (
	"io"
	"math"
)

const (
	// Sliding window and symbol layout.
	arjWinSize   = 32768          // sliding window size in bytes
	arjWinMask   = arjWinSize - 1 // mask for wrapping window index
	threshold    = 3              // minimum match length
	literalLimit = 256            // symbols below this are literal bytes

	// Alphabet sizes and bit widths for code counts.
	symbols      = 510 // 256 byte values plus 254 match lengths
	distances    = 17  // distance code alphabet size
	preTrees     = 19  // pre-tree code alphabet size
	symbolBits   = 9   // bits for symbol count
	distanceBits = 5   // bits for distance count
	preTreeBits  = 5   // bits for pre-tree count
	blockBits    = 16  // bits for block symbol count

	// Lookup table and tree limits.
	symbolTableBits   = 12          // symbol lookup table width in bits
	distanceTableBits = 8           // distance and pre-tree lookup table width in bits
	maxCodeLen        = 16          // maximum huffman code length in bits
	treeCap           = 2 * symbols // binary tree node array capacity

	// Code length encoding markers and offsets.
	treeInitBits = 3  // initial bits per pre-tree length
	treeExtMark  = 7  // signals unary length extension
	treeSkipAt   = 3  // index where zero-run skip follows
	treeSkipBits = 2  // bits for pre-tree zero-run count
	runMax       = 2  // maximum symbol representing a zero run
	run1Bits     = 4  // extra bits for symbol 1 zero run
	run1Base     = 3  // base zero-run length for symbol 1
	run2Base     = 20 // base zero-run length for symbol 2
)

type huffman struct {
	width   uint     // direct lookup width in bits
	symbols int      // number of active symbols
	table   []uint16 // direct lookup table
	left    []uint16 // left child links for codes longer than width
	right   []uint16 // right child links for codes longer than width
	lengths []byte   // bit length of each symbol
}

// newTable allocates a Huffman lookup table and backing tree arrays.
func newTable(maxChars int, width uint) huffman {
	return huffman{
		width:   width,
		symbols: 0,
		table:   make([]uint16, 1<<width),
		left:    make([]uint16, treeCap),
		right:   make([]uint16, treeCap),
		lengths: make([]byte, maxChars),
	}
}

// constant fills the table so every lookup returns symbol with zero bits consumed.
func (h *huffman) constant(symbols int, symbol uint16) {
	h.symbols = symbols
	clear(h.lengths[:symbols])
	for i := range h.table {
		h.table[i] = symbol
	}
}

// build constructs the lookup table and fallback tree from per-symbol bit lengths.
func (h *huffman) build(symbols int, lengths []byte) error {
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

	shift := maxCodeLen - h.width
	var weight [maxCodeLen + 1]uint32
	for i := uint(1); i <= h.width; i++ {
		start[i] >>= shift
		weight[i] = 1 << (h.width - i)
	}
	for i := h.width + 1; i <= maxCodeLen; i++ {
		weight[i] = 1 << (maxCodeLen - i)
	}

	clear(h.table)
	copy(h.lengths[:symbols], lengths[:symbols])

	avail := uint16(min(max(symbols, 0), math.MaxUint16))
	for symbol := range symbols {
		length := uint(lengths[symbol])
		if length == 0 {
			continue
		}
		next := start[length] + weight[length]
		err := h.insert(uint16(symbol), length, start[length], next, shift, &avail)
		if err != nil {
			return err
		}
		start[length] = next
	}

	return nil
}

// insert places one symbol into the direct table or fallback binary tree.
func (h *huffman) insert(symbol uint16, length uint, code, next uint32, shift uint, avail *uint16) error {
	if length <= h.width {
		for i := code; i < next; i++ {
			if int(i) >= len(h.table) {
				return ErrCorrupt
			}
			h.table[i] = symbol
		}
		return nil
	}

	mask := uint32(1 << (maxCodeLen - 1 - h.width))
	node := &h.table[code>>shift]
	for range length - h.width {
		if *node == 0 {
			if int(*avail) >= len(h.left) {
				return ErrCorrupt
			}
			h.left[*avail] = 0
			h.right[*avail] = 0
			*node = *avail
			*avail++
		}
		if (code & mask) != 0 {
			node = &h.right[*node]
		} else {
			node = &h.left[*node]
		}
		code <<= 1
	}
	*node = symbol
	return nil
}

// decode reads the next Huffman symbol from br.
func (h *huffman) decode(br *bitReader) (uint16, error) {
	symbol := h.table[br.peek(h.width)]
	if int(symbol) < h.symbols {
		br.skip(uint(h.lengths[symbol]))
		return symbol, nil
	}

	br.skip(h.width)
	for int(symbol) >= h.symbols {
		if int(symbol) >= len(h.left) {
			return 0, ErrCorrupt
		}
		if br.next(1) != 0 {
			symbol = h.right[symbol]
			continue
		}
		symbol = h.left[symbol]
	}
	return symbol, nil
}

type decoder struct {
	br       *bitReader     // input bit stream
	preTree  huffman        // reads code lengths for the symbol table
	symbol   huffman        // literal and match-length table
	distance huffman        // match-distance table
	preTrees [preTrees]byte // scratch buffer for pre-tree code lengths
	symbols  [symbols]byte  // scratch buffer for symbol code lengths
}

// newDecoder initializes a decoder with reusable Huffman tables.
func newDecoder(r io.Reader) *decoder {
	return &decoder{
		br:       newBitReader(r),
		preTree:  newTable(preTrees, distanceTableBits),
		symbol:   newTable(symbols, symbolTableBits),
		distance: newTable(distances, distanceTableBits),
		preTrees: [preTrees]byte{},
		symbols:  [symbols]byte{},
	}
}

// lengths reads pre-tree or distance code lengths into dst.
func (d *decoder) lengths(dst *huffman, symbols int, count uint, skipAt int) error {
	n := int(d.br.next(count))
	if n == 0 {
		symbol := d.br.next(count)
		if int(symbol) >= symbols {
			return ErrCorrupt
		}
		dst.constant(symbols, symbol)
		return nil
	}

	if n > symbols {
		return ErrCorrupt
	}

	clear(d.preTrees[:symbols])
	for i := 0; i < n; {
		length := int(d.br.next(treeInitBits))
		if length == treeExtMark {
			for d.br.next(1) != 0 {
				length++
				if length > maxCodeLen {
					return ErrCorrupt
				}
			}
		}
		d.preTrees[i] = byte(min(max(length, 0), math.MaxUint8))
		i++
		if i != skipAt {
			continue
		}
		skip := int(d.br.next(treeSkipBits))
		for range skip {
			if i >= symbols {
				break
			}
			d.preTrees[i] = 0
			i++
		}
	}

	return dst.build(symbols, d.preTrees[:symbols])
}

// block reads literal and match-length code lengths using the pre-tree table.
func (d *decoder) block() error {
	n := int(d.br.next(symbolBits))
	if n == 0 {
		symbol := d.br.next(symbolBits)
		if int(symbol) >= symbols {
			return ErrCorrupt
		}
		d.symbol.constant(symbols, symbol)
		return nil
	}

	if n > symbols {
		return ErrCorrupt
	}

	clear(d.symbols[:])
	for i := 0; i < n; {
		length, err := d.preTree.decode(d.br)
		if err != nil {
			return err
		}
		if length > runMax {
			d.symbols[i] = byte(min(length, math.MaxUint8) - runMax)
			i++
			continue
		}
		var skip int
		switch length {
		case 0:
			skip = 1
		case 1:
			skip = int(d.br.next(run1Bits)) + run1Base
		default:
			skip = int(d.br.next(symbolBits)) + run2Base
		}
		for range skip {
			if i >= symbols {
				break
			}
			d.symbols[i] = 0
			i++
		}
	}

	return d.symbol.build(symbols, d.symbols[:])
}

// next reads the next block header and rebuilds the three Huffman tables.
func (d *decoder) next() (int, error) {
	size := int(d.br.next(blockBits))
	if size == 0 {
		return 0, nil
	}

	err := d.lengths(&d.preTree, preTrees, preTreeBits, treeSkipAt)
	if err != nil {
		return 0, err
	}

	err = d.block()
	if err != nil {
		return 0, err
	}

	err = d.lengths(&d.distance, distances, distanceBits, -1)
	if err != nil {
		return 0, err
	}

	return size, nil
}

// decode reads a match distance offset from the distance table.
func (d *decoder) decode() (int, error) {
	p, err := d.distance.decode(d.br)
	if err != nil {
		return 0, err
	}
	switch p {
	case 0:
		return 0, nil
	case 1:
		return 1, nil
	default:
		return (1 << (p - 1)) + int(d.br.next(uint(p-1))), nil
	}
}

// copyMatch copies length bytes from the sliding window into out, stopping at origSize.
func copyMatch(out, window []byte, winPos, dist, length, size int) ([]byte, int) {
	for range length {
		if len(out) >= size {
			break
		}
		b := window[(winPos-dist-1)&arjWinMask]
		out = append(out, b)
		window[winPos] = b
		winPos = (winPos + 1) & arjWinMask
	}
	return out, winPos
}

// decode decompresses ARJ methods 1, 2, and 3.
func decode(r io.Reader, size int) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}

	window := make([]byte, arjWinSize)
	winPos := 0
	dec := newDecoder(r)
	out := make([]byte, 0, min(size, maxCap))

	var blockSize int
	for len(out) < size {
		if blockSize == 0 {
			var err error
			blockSize, err = dec.next()
			if err != nil {
				return nil, err
			}
			if blockSize == 0 {
				break
			}
		}
		blockSize--

		symbol, err := dec.symbol.decode(dec.br)
		if err != nil {
			return nil, err
		}
		if dec.br.pastEOF {
			return nil, io.ErrUnexpectedEOF
		}
		if symbol < literalLimit {
			b := byte(symbol)
			out = append(out, b)
			window[winPos] = b
			winPos = (winPos + 1) & arjWinMask
			continue
		}

		dist, err := dec.decode()
		if err != nil {
			return nil, err
		}
		if dec.br.pastEOF {
			return nil, io.ErrUnexpectedEOF
		}
		length := int(symbol) - literalLimit + threshold
		out, winPos = copyMatch(out, window, winPos, dist, length, size)
	}

	return out, nil
}
