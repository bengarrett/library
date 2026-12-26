package dms

import (
	"fmt"
	"io"
)

const (
	heavySymbols  = 510    // total byte and copy-length codes
	heavyPosMax   = 20     // largest distance-code table size
	heavy1Pos     = 14     // distance codes used by mode 5
	heavy2Pos     = 15     // distance codes used by mode 6
	heavyWindow   = 16384  // size of the recent-byte buffer
	heavyCharBits = 12     // bits read at once for byte and length lookups
	heavyPosBits  = 8      // bits read at once for distance lookups
	maxCodeLen    = 16     // longest allowed code in bits
	byteMask      = 0xFF   // keeps the low 8 bits
	wordMask      = 0xFFFF // keeps the low 16 bits
	heavy1Mask    = 0x0FFF // wrap mask for mode 5 buffer (4 KiB)
	heavy2Mask    = 0x1FFF // wrap mask for mode 6 buffer (8 KiB)
)

// heavy unpacks DMS modes 5 and 6 tracks using lookup tables and a recent-byte buffer.
type heavy struct {
	bits        bitReader                  // reads individual bits from the compressed track
	charLengths [heavySymbols]byte         // bit length of each byte or copy-length code
	posLengths  [heavyPosMax]byte          // bit length of each copy-distance code
	charTable   [1 << heavyCharBits]uint16 // fast lookup table for bytes and copy lengths
	posTable    [1 << heavyPosBits]uint16  // fast lookup table for copy distances
	left        [2 * heavySymbols]uint16   // left branch links for longer codes
	right       [2 * heavySymbols]uint16   // right branch links for longer codes
	posCodes    int                        // number of distance codes for the active mode
	windowMask  int                        // wrap mask for the recent-byte buffer
	history     [heavyWindow]byte          // recent unpacked bytes used when copying earlier text
	writePos    int                        // next write position in history
	lastDist    uint16                     // most recent copy distance for repeat codes
	hasTrees    bool                       // whether lookup tables have been loaded
}

func newHeavy() *heavy {
	return &heavy{
		bits:        bitReader{data: nil, index: 0, buffer: 0, count: 0},
		charLengths: [heavySymbols]byte{},
		posLengths:  [heavyPosMax]byte{},
		charTable:   [1 << heavyCharBits]uint16{},
		posTable:    [1 << heavyPosBits]uint16{},
		left:        [2 * heavySymbols]uint16{},
		right:       [2 * heavySymbols]uint16{},
		posCodes:    heavy1Pos,
		windowMask:  heavy1Mask,
		history:     [heavyWindow]byte{},
		writePos:    0,
		lastDist:    0,
		hasTrees:    false,
	}
}

func (h *heavy) reset(src []byte, mode6 bool) {
	h.bits = bitReader{data: src, index: 0, buffer: 0, count: 0}
	posCodes, windowMask := heavy1Pos, heavy1Mask
	if mode6 {
		posCodes, windowMask = heavy2Pos, heavy2Mask
	}
	if h.posCodes != posCodes {
		h.hasTrees = false
	}
	h.posCodes = posCodes
	h.windowMask = windowMask
}

func (h *heavy) get(n uint) (uint16, error) {
	var val uint16
	for n > bitsPerByte {
		b, err := h.bits.get(bitsPerByte)
		if err != nil {
			return 0, fmt.Errorf("%w: heavy bits truncated", ErrInvalid)
		}
		val = (val << bitsPerByte) | uint16(b)
		n -= bitsPerByte
	}
	if n > 0 {
		b, err := h.bits.get(n)
		if err != nil {
			return 0, fmt.Errorf("%w: heavy bits truncated", ErrInvalid)
		}
		val = (val << n) | uint16(b)
	}
	return val, nil
}

func (h *heavy) peek(n uint) uint16 {
	h.bits.fill(n)
	if h.bits.count < n {
		// Pad with zero bits only for table lookahead; drop enforces real EOF.
		pad := n - h.bits.count
		val := (h.bits.buffer << pad) & ((1 << n) - 1)
		return uint16(val & wordMask)
	}
	val := (h.bits.buffer >> (h.bits.count - n)) & ((1 << n) - 1)
	return uint16(val & wordMask)
}

func (h *heavy) drop(n uint) error {
	h.bits.fill(n)
	if h.bits.count < n {
		return io.ErrUnexpectedEOF
	}
	h.bits.count -= n
	return nil
}

type tableBuilder struct {
	table     []uint16
	left      []uint16
	right     []uint16
	tableBits uint
	shift     uint
	mask      uint16
	nextNode  uint16
}

// insert adds one symbol into the lookup table, creating overflow branches when needed.
func (tb *tableBuilder) insert(symbol uint16, codeLen uint, startCode, nextCode uint16) bool {
	if codeLen <= tb.tableBits {
		for i := startCode; i < nextCode; i++ {
			if int(i) >= len(tb.table) {
				return false
			}
			tb.table[i] = symbol
		}
		return true
	}

	code := startCode
	slot := &tb.table[code>>tb.shift]
	for remaining := codeLen - tb.tableBits; remaining != 0; remaining-- {
		if *slot == 0 {
			if int(tb.nextNode) >= len(tb.left) {
				return false
			}
			tb.right[tb.nextNode] = 0
			tb.left[tb.nextNode] = 0
			*slot = tb.nextNode
			tb.nextNode++
		}
		if code&tb.mask != 0 {
			slot = &tb.right[*slot]
		} else {
			slot = &tb.left[*slot]
		}
		code <<= 1
	}
	*slot = symbol
	return true
}

type treeSpec struct {
	countBits uint     // bits used for the number of codes in the header
	lenBits   uint     // bits used for each code length
	limit     int      // total number of symbols in the tree
	tableBits uint     // bits used for the fast lookup table
	lengths   []byte   // output slice of symbol code lengths
	table     []uint16 // output lookup table
}

// codeStarts computes canonical starting codes for spec.lengths and rejects
// invalid, empty, or incomplete trees.
func codeStarts(lengths []byte, limit int) ([maxCodeLen + 2]uint16, bool) {
	var counts [maxCodeLen + 1]uint16
	var starts [maxCodeLen + 2]uint16
	for i := range limit {
		codeLen := lengths[i]
		if codeLen > maxCodeLen {
			return starts, false
		}
		counts[codeLen]++
	}
	if int(counts[0]) == limit {
		return starts, false
	}
	const startShift = 16
	var total uint32
	for i := 1; i <= maxCodeLen; i++ {
		weight := uint32(counts[i]) << (startShift - i)
		total += weight
		starts[i+1] = starts[i] + (counts[i] << (startShift - i))
	}
	return starts, total == 1<<startShift
}

// build turns symbol bit lengths into a fast lookup table and overflow tree.
func (h *heavy) build(spec treeSpec) bool {
	if spec.limit < 0 || spec.limit > heavySymbols || spec.limit > len(spec.lengths) {
		return false
	}
	starts, ok := codeStarts(spec.lengths, spec.limit)
	if !ok {
		return false
	}

	const startShift = 16
	var weights [maxCodeLen + 1]uint16
	shift := startShift - spec.tableBits
	for i := uint(1); i <= spec.tableBits; i++ {
		starts[i] >>= shift
		weights[i] = 1 << (spec.tableBits - i)
	}
	for i := spec.tableBits + 1; i <= maxCodeLen; i++ {
		weights[i] = 1 << (startShift - i)
	}

	fillStart := starts[spec.tableBits+1] >> shift
	if fillStart != 0 && int(fillStart) < len(spec.table) {
		clear(spec.table[fillStart:])
	}

	tb := tableBuilder{
		table:     spec.table,
		left:      h.left[:],
		right:     h.right[:],
		tableBits: spec.tableBits,
		shift:     shift,
		mask:      uint16(1 << (startShift - 1 - spec.tableBits)),
		nextNode:  uint16(spec.limit & wordMask),
	}
	for symbol := range spec.limit {
		codeLen := uint(spec.lengths[symbol])
		if codeLen == 0 {
			continue
		}
		nextStart := starts[codeLen] + weights[codeLen]
		if !tb.insert(uint16(symbol), codeLen, starts[codeLen], nextStart) {
			return false
		}
		starts[codeLen] = nextStart
	}

	return true
}

// tree reads one symbol lookup tree from the compressed track.
func (h *heavy) tree(spec treeSpec) error {
	rawCount, err := h.get(spec.countBits)
	if err != nil {
		return err
	}
	count := int(rawCount)
	if count == 0 {
		single, err := h.get(spec.countBits)
		if err != nil {
			return err
		}
		if int(single) >= spec.limit {
			return fmt.Errorf("%w: heavy single symbol %d exceeds %d", ErrInvalid, single, spec.limit-1)
		}
		clear(spec.lengths)
		for i := range spec.table {
			spec.table[i] = single
		}
		return nil
	}
	if count > spec.limit {
		return fmt.Errorf("%w: heavy tree size %d exceeds %d", ErrInvalid, count, spec.limit)
	}

	for i := range count {
		rawLen, err := h.get(spec.lenBits)
		if err != nil {
			return err
		}
		spec.lengths[i] = byte(rawLen & byteMask)
	}
	clear(spec.lengths[count:spec.limit])
	if !h.build(spec) {
		return fmt.Errorf("%w: invalid heavy lookup table", ErrInvalid)
	}
	return nil
}

func (h *heavy) overflow(node uint16, limit int, tableBits uint) (uint16, error) {
	mask := uint16(1 << (maxCodeLen - 1 - tableBits))
	peek := h.peek(maxCodeLen)
	for int(node) >= limit {
		if int(node) >= len(h.left) {
			return 0, fmt.Errorf("%w: heavy tree index out of range", ErrInvalid)
		}
		if peek&mask != 0 {
			node = h.right[node]
		} else {
			node = h.left[node]
		}
		mask >>= 1
		if mask == 0 && int(node) >= limit {
			return 0, fmt.Errorf("%w: heavy code exceeds max length", ErrInvalid)
		}
	}
	return node, nil
}

type lookup struct {
	table     []uint16 // fast lookup table to index into
	lengths   []byte   // bit length of each code in the table
	limit     int      // total number of valid codes
	tableBits uint     // number of bits read for the initial lookup
	name      string   // label used in error messages
}

// entry reads one code using spec and drops its bit length from the stream.
func (h *heavy) entry(spec lookup) (uint16, error) {
	entry := spec.table[h.peek(spec.tableBits)]
	if int(entry) >= spec.limit {
		var err error
		entry, err = h.overflow(entry, spec.limit, spec.tableBits)
		if err != nil {
			return 0, err
		}
	}
	err := h.drop(uint(spec.lengths[entry]))
	if err != nil {
		return 0, fmt.Errorf("%w: heavy %s truncated", ErrInvalid, spec.name)
	}
	return entry, nil
}

// symbol reads the next literal byte or copy length from the stream.
func (h *heavy) symbol() (uint16, error) {
	return h.entry(lookup{
		table:     h.charTable[:],
		lengths:   h.charLengths[:],
		limit:     heavySymbols,
		tableBits: heavyCharBits,
		name:      "symbol",
	})
}

// distance reads how far back to copy bytes from, reusing the previous distance on the repeat code.
func (h *heavy) distance() (uint16, error) {
	code, err := h.entry(lookup{
		table:     h.posTable[:],
		lengths:   h.posLengths[:],
		limit:     h.posCodes,
		tableBits: heavyPosBits,
		name:      "distance",
	})
	if err != nil {
		return 0, err
	}
	if int(code) != h.posCodes-1 {
		if code > 0 {
			shift := uint(code - 1)
			extra, err := h.get(shift)
			if err != nil {
				return 0, err
			}
			code = (1 << shift) | extra
		}
		h.lastDist = code
	}
	return h.lastDist, nil
}

// trees reads both the byte/length and distance lookup tables.
func (h *heavy) trees() error {
	const (
		charCountBits = 9
		charLenBits   = 5
		posCountBits  = 5
		posLenBits    = 4
	)
	err := h.tree(treeSpec{
		countBits: charCountBits,
		lenBits:   charLenBits,
		limit:     heavySymbols,
		tableBits: heavyCharBits,
		lengths:   h.charLengths[:],
		table:     h.charTable[:],
	})
	if err != nil {
		return err
	}
	return h.tree(treeSpec{
		countBits: posCountBits,
		lenBits:   posLenBits,
		limit:     h.posCodes,
		tableBits: heavyPosBits,
		lengths:   h.posLengths[:],
		table:     h.posTable[:],
	})
}

// unpack reads th.rleLen bytes of mode 5 or mode 6 data from src.
func (h *heavy) unpack(src []byte, th *trackHeader) ([]byte, error) {
	size := th.rleLen
	if size <= 0 || size > maxTrackBytes {
		return nil, fmt.Errorf("%w: invalid heavy output size %d", ErrInvalid, size)
	}
	h.reset(src, th.mode == Heavy2)

	const (
		newTreesFlag = 0x02
		literals     = 256
		minMatch     = 3
	)
	if th.flags&newTreesFlag != 0 || !h.hasTrees {
		err := h.trees()
		if err != nil {
			return nil, err
		}
		h.hasTrees = true
	}

	out := make([]byte, 0, size)
	for len(out) < size {
		sym, err := h.symbol()
		if err != nil {
			return nil, err
		}
		if sym < literals {
			b := byte(sym & byteMask)
			out = append(out, b)
			h.history[h.writePos&h.windowMask] = b
			h.writePos++
			continue
		}
		length := int(sym) - literals + minMatch
		dist, err := h.distance()
		if err != nil {
			return nil, err
		}
		readPos := h.writePos - int(dist) - 1
		for range length {
			if len(out) >= size {
				break
			}
			b := h.history[readPos&h.windowMask]
			readPos++
			out = append(out, b)
			h.history[h.writePos&h.windowMask] = b
			h.writePos++
		}
	}

	return out, nil
}
