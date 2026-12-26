package pak

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	// Dictionary codes and limits.
	maxCode      = 8192   // maximum number of LZW dictionary entries
	eofCode      = 0x100  // end-of-stream symbol code
	firstCode    = 0x101  // first dynamic dictionary code
	literalLimit = 256    // number of single-byte literal values
	emptySlot    = 0xFFFF // sentinel prefix for unused dictionary slots
	byteBits     = 8      // bits per byte

	// Mode-switching ring buffer and size growth.
	ringLen    = 500 // size of the recent-symbol tracking ring
	ringThresh = 375 // string count threshold for toggling literal-bit mode
	initBump   = 2   // initial symbol count threshold for size growth

	// Eviction usage counters.
	usageMark = 4 // usage counter value assigned on access
	usageInit = 2 // initial usage counter for new entries
)

// bitReader reads bits from the lowest bit first.
type bitReader struct {
	r   *bufio.Reader
	buf uint32
	n   uint
}

// read returns the next count bits from the stream.
func (b *bitReader) read(count uint) (uint16, error) {
	for b.n < count {
		by, err := b.r.ReadByte()
		if err != nil {
			return 0, fmt.Errorf(format, "read byte", err)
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

// crushState holds the adaptive LZW dictionary and mode-switching state.
type crushState struct {
	prefix           [maxCode]uint16 // parent code for each dictionary entry
	suffix           [maxCode]byte   // trailing byte for each dictionary entry
	usage            [maxCode]int    // clock-eviction usage counter per slot
	stack            [maxCode]byte   // scratch buffer for reversing decoded strings
	stringRing       [ringLen]bool   // tracks whether recent symbols were strings
	ringIndex        int             // next write position in stringRing
	numRecentStrings int             // count of true entries in stringRing
	useLiteralBit    bool            // whether symbols use a leading literal flag bit
	symbolSize       uint            // current bit width of dictionary codes
	nextSizeBump     int             // symbol count threshold for growing symbolSize
	numSymbols       int             // next unused dictionary slot index
	usageIndex       int             // clock hand position for eviction scans
	prevCode         uint16          // previously decoded symbol code
	prevFirst        byte            // first byte of the previously decoded string
	hasPrev          bool            // whether a previous symbol has been decoded
}

// newCrushState initializes the LZW dictionary with literal byte entries.
func newCrushState() *crushState {
	s := &crushState{
		prefix:           [maxCode]uint16{},
		suffix:           [maxCode]byte{},
		usage:            [maxCode]int{},
		stack:            [maxCode]byte{},
		stringRing:       [ringLen]bool{},
		ringIndex:        0,
		numRecentStrings: 0,
		useLiteralBit:    true,
		symbolSize:       1,
		nextSizeBump:     initBump,
		numSymbols:       firstCode,
		usageIndex:       firstCode,
		prevCode:         0,
		prevFirst:        0,
		hasPrev:          false,
	}
	for i := range maxCode {
		s.prefix[i] = emptySlot
	}
	for i := range literalLimit {
		s.suffix[i] = byte(i)
	}
	return s
}

// read the next literal or dictionary symbol code from br.
// It returns the decoded symbol, true if EOF was reached before reading a symbol,
// and any read error.
func (s *crushState) read(br *bitReader) (uint16, bool, error) {
	if !s.useLiteralBit {
		v, err := br.read(s.symbolSize)
		if errors.Is(err, io.EOF) {
			return 0, true, nil
		}
		if err != nil {
			return 0, false, err
		}
		if v < literalLimit {
			v ^= 0xFF
		}
		return v, false, nil
	}

	flag, err := br.read(1)
	if errors.Is(err, io.EOF) {
		return 0, true, nil
	}
	if err != nil {
		return 0, false, err
	}
	if flag != 0 {
		v, err := br.read(s.symbolSize)
		if err != nil {
			return 0, false, err
		}
		return v + literalLimit, false, nil
	}
	v, err := br.read(byteBits)
	if err != nil {
		return 0, false, err
	}
	return v, false, nil
}

// update the symbol count threshold for growing symbolSize.
func (s *crushState) update() {
	s.nextSizeBump = 1 << s.symbolSize
	if !s.useLiteralBit {
		s.nextSizeBump -= literalLimit
	}
}

// mode tracks recent string usage and toggles literal-bit mode when needed.
func (s *crushState) mode(symbol uint16) {
	if s.stringRing[s.ringIndex] {
		s.numRecentStrings--
	}
	if symbol < literalLimit {
		s.stringRing[s.ringIndex] = false
	} else {
		s.stringRing[s.ringIndex] = true
		s.numRecentStrings++
	}
	s.ringIndex = (s.ringIndex + 1) % ringLen

	manyLiterals := s.numRecentStrings < ringThresh
	if manyLiterals != s.useLiteralBit {
		s.useLiteralBit = manyLiterals
		s.update()
	}
}

// refresh the usage counter for sym and its prefix chain.
func (s *crushState) refresh(symbol uint16) {
	cur := symbol
	for range maxCode {
		if int(cur) >= maxCode {
			return
		}
		s.usage[cur] = usageMark
		p := s.prefix[cur]
		if p == emptySlot {
			return
		}
		cur = p
	}
}

// evict scans the dictionary clockwise and returns the least used slot.
func (s *crushState) evict() int {
	minIndex := firstCode
	minUsage := math.MaxInt
	index := s.usageIndex
	for {
		index++
		if index == maxCode {
			index = firstCode
		}
		if s.usage[index] < minUsage {
			minIndex = index
			minUsage = s.usage[index]
		}
		s.usage[index]--
		if s.usage[index] == 0 || index == s.usageIndex {
			break
		}
	}
	s.usageIndex = index
	return minIndex
}

// insert adds a new dictionary entry using the previous code and firstChar.
func (s *crushState) insert(first byte) {
	if !s.hasPrev {
		return
	}
	slot := s.numSymbols
	if s.numSymbols < maxCode {
		s.numSymbols++
	} else {
		slot = s.evict()
	}
	s.prefix[slot] = s.prevCode
	s.suffix[slot] = first
	s.usage[slot] = usageInit
}

// decode expands symbol into buf, updates the dictionary, and grows symbolSize.
func (s *crushState) decode(buf *bytes.Buffer, symbol uint16) error {
	if int(symbol) >= maxCode {
		return ErrCorrupt
	}

	var top int
	current := symbol
	if int(symbol) == s.numSymbols && s.numSymbols < maxCode {
		if !s.hasPrev {
			return ErrCorrupt
		}
		s.stack[top] = s.prevFirst
		top++
		current = s.prevCode
	} else if symbol >= firstCode && s.prefix[symbol] == emptySlot {
		return ErrCorrupt
	}

	for current >= literalLimit {
		if top >= maxCode-1 || int(current) >= maxCode || s.prefix[current] == emptySlot {
			return ErrCorrupt
		}
		s.stack[top] = s.suffix[current]
		top++
		current = s.prefix[current]
	}

	firstChar := s.suffix[current]
	s.stack[top] = firstChar
	top++

	s.insert(firstChar)

	for top > 0 {
		top--
		buf.WriteByte(s.stack[top])
	}

	s.prevCode = symbol
	s.prevFirst = firstChar
	s.hasPrev = true

	if s.numSymbols-firstCode >= s.nextSizeBump {
		s.symbolSize++
		s.update()
	}
	return nil
}

// uncrush decompresses NoGate PAK method 10 Crushed data.
func uncrush(r io.Reader) ([]byte, error) {
	br := &bitReader{r: bufio.NewReader(r), buf: 0, n: 0}
	state := newCrushState()
	var out bytes.Buffer

	for {
		sym, eof, err := state.read(br)
		if err != nil {
			return nil, err
		}
		if eof || sym == eofCode {
			return out.Bytes(), nil
		}

		state.refresh(sym)
		state.mode(sym)

		err = state.decode(&out, sym)
		if err != nil {
			return nil, err
		}
	}
}
