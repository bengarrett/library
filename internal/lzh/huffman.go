package lzh

import (
	"errors"
	"math"
)

// ErrCorrupt is returned when a Huffman table or code stream is malformed.
var ErrCorrupt = errors.New("lzh: corrupt Huffman data")

const (
	maxCodeLen = 16 // maximum Huffman code length in bits
	maxSymbols = 510
	treeCap    = 2 * maxSymbols
)

// Table stores a static Huffman lookup table and fallback binary tree.
type Table struct {
	width   uint     // direct lookup width in bits
	symbols int      // number of active symbols
	table   []uint16 // direct lookup table for short codes
	left    []uint16 // left child links for codes longer than width
	right   []uint16 // right child links for codes longer than width
	lengths []byte   // bit length of each symbol
}

// NewTable allocates a Huffman lookup table for up to maxChars symbols.
func NewTable(maxChars int, width uint) Table {
	return Table{
		width:   width,
		symbols: 0,
		table:   make([]uint16, 1<<width),
		left:    make([]uint16, treeCap),
		right:   make([]uint16, treeCap),
		lengths: make([]byte, maxChars),
	}
}

// Constant fills the table so every lookup returns symbol with zero bits consumed.
func (h *Table) Constant(symbols int, symbol uint16) {
	h.symbols = symbols
	clear(h.lengths[:symbols])
	for i := range h.table {
		h.table[i] = symbol
	}
}

// Build populates the lookup table and fallback tree from per-symbol bit lengths.
func (h *Table) Build(symbols int, lengths []byte) error {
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

// Decode reads the next Huffman symbol from br.
func (h *Table) Decode(br *BitReader) (uint16, error) {
	symbol := h.table[br.Peek(h.width)]
	if int(symbol) < h.symbols {
		br.Skip(uint(h.lengths[symbol]))
		return symbol, nil
	}

	br.Skip(h.width)
	for int(symbol) >= h.symbols {
		if int(symbol) >= len(h.left) {
			return 0, ErrCorrupt
		}
		if br.Read(1) != 0 {
			symbol = h.right[symbol]
			continue
		}
		symbol = h.left[symbol]
	}
	return symbol, nil
}

// insert places one symbol into the direct table or fallback binary tree.
func (h *Table) insert(symbol uint16, length uint, code, next uint32, shift uint, avail *uint16) error {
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
