package wrp

import "math"

const (
	// Bit and buffer helpers.
	byteBits  = 8 // bits in a byte
	byteShift = 3 // bit shift to divide by byteBits
	byteMask  = 7 // bit mask for modulo byteBits
	capScale  = 2 // initial output buffer multiplier

	// RLE.
	rleEscape = 0x90 // escape byte introducing a repeat count

	// LZW.
	lzwMaxBits = 12              // maximum LZW code width in bits
	lzwMinBits = 9               // initial LZW code width in bits
	lzwClear   = 256             // clear-table code
	lzwFirst   = 257             // first free dictionary code
	lzwTable   = 1 << lzwMaxBits // dictionary table size

	// Huffman.
	hufEOF     = 256 // end-of-stream symbol
	hufMaxVals = 257 // maximum number of Huffman symbols
	hufBits16  = 16  // bit width of serialized node entries
)

// rle expands Warp v1.1 RLE escape sequences into an output slice.
type rle struct {
	out     []byte // decoded output buffer
	last    byte   // most recently emitted byte for repeat runs
	escaped bool   // true when the next byte is a repeat count or literal escape
}

// put writes a single byte through the RLE decoder, returning false if output exceeds maxChunk.
func (w *rle) put(b byte) bool {
	if !w.escaped {
		if b == rleEscape {
			w.escaped = true
			return true
		}
		return w.emit(b)
	}

	w.escaped = false
	if b == 0 {
		return w.emit(rleEscape)
	}

	count := int(b) - 1
	if len(w.out)+count > maxChunk {
		return false
	}
	for range count {
		w.out = append(w.out, w.last)
	}
	return true
}

// emit appends b to the output buffer and records it as the last byte.
func (w *rle) emit(b byte) bool {
	if len(w.out) >= maxChunk {
		return false
	}
	w.out = append(w.out, b)
	w.last = b
	return true
}

// unpack decompresses an RLE-encoded Warp v1.1 chunk.
func unpack(src []byte) ([]byte, bool) {
	w := rle{out: make([]byte, 0, len(src)), last: 0, escaped: false}
	for _, b := range src {
		if !w.put(b) {
			return nil, false
		}
	}
	return w.out, true
}

// codeReader reads variable-width LZW codes from a byte slice.
type codeReader struct {
	src     []byte           // remaining input stream bytes
	pos     int              // current read index into src
	buf     [lzwMaxBits]byte // current block of packed LZW codes
	offset  int              // bit offset within buf
	bits    int              // valid bits available in buf
	width   int              // current code width in bits
	maxCode int              // highest code allowed at nBits width
	next    int              // next dictionary code to be assigned
	clear   bool             // true when code width should reset to lzwMinBits
}

// refill updates the code width if needed and loads the next block of packed bytes into buf.
func (r *codeReader) refill() bool {
	switch {
	case r.clear:
		r.width = lzwMinBits
		r.maxCode = (1 << r.width) - 1
		r.clear = false
	case r.next > r.maxCode:
		r.width++
		r.maxCode = (1 << r.width) - 1
		if r.width == lzwMaxBits {
			r.maxCode = lzwTable
		}
	}

	n := copy(r.buf[:r.width], r.src[r.pos:])
	if n == 0 {
		return false
	}

	r.pos += n
	r.offset = 0
	r.bits = (n * byteBits) - (r.width - 1)
	return true
}

// nextCode reads the next variable-width LZW code from buf, or returns -1 at EOF.
func (r *codeReader) nextCode() int {
	if (r.clear || r.offset >= r.bits || r.next > r.maxCode) && !r.refill() {
		return -1
	}

	byteIdx := r.offset >> byteShift
	bitOff := r.offset & byteMask
	rem := r.width

	// Read the remaining bits from the starting byte.
	code := int(r.buf[byteIdx]) >> bitOff
	byteIdx++
	shift := byteBits - bitOff
	rem -= shift

	// Read a full middle byte when more than 8 bits remain.
	if rem >= byteBits {
		code |= int(r.buf[byteIdx]) << shift
		byteIdx++
		shift += byteBits
		rem -= byteBits
	}

	// Mask and append any trailing partial byte.
	if rem > 0 {
		code |= (int(r.buf[byteIdx]) & ((1 << rem) - 1)) << shift
	}
	r.offset += r.width
	return code
}

// codeDecoder holds the LZW dictionary and RLE output writer for decoding a chunk.
type codeDecoder struct {
	lr      codeReader       // variable-width LZW code reader
	w       rle              // RLE expander writing decoded bytes
	prefix  [lzwTable]uint16 // dictionary prefix codes
	suffix  [lzwTable]byte   // dictionary trailing bytes
	stack   [lzwTable]byte   // temporary reversal buffer for emitted strings
	oldCode int              // previous LZW code emitted
	finChar byte             // first byte of the most recently emitted string
}

// emitString expands code through the LZW dictionary and writes the bytes in forward order.
func (d *codeDecoder) emitString(code int) bool {
	if code > d.lr.next {
		return false
	}

	sp := 0
	// Special KwKwK case: the code refers to the entry about to be added.
	if code == d.lr.next {
		d.stack[sp] = d.finChar
		sp++
		code = d.oldCode
	}

	// Walk the prefix chain backward onto the stack.
	for code >= lzwClear {
		if sp >= len(d.stack) || code >= lzwTable {
			return false
		}
		d.stack[sp] = d.suffix[code]
		sp++
		code = int(d.prefix[code])
	}

	if sp >= len(d.stack) || code < 0 || code > math.MaxUint8 {
		return false
	}
	d.finChar = d.suffix[code]
	d.stack[sp] = d.finChar
	sp++

	// Emit the stack in reverse order to reconstruct the original string.
	for sp > 0 {
		sp--
		if !d.w.put(d.stack[sp]) {
			return false
		}
	}
	return true
}

func (d *codeDecoder) add() bool {
	if d.lr.next >= lzwTable {
		return true
	}
	if d.oldCode < 0 || d.oldCode > math.MaxUint16 {
		return false
	}
	d.prefix[d.lr.next] = uint16(d.oldCode)
	d.suffix[d.lr.next] = d.finChar
	d.lr.next++
	return true
}

// unpackLZW decompresses a 12-bit LZW and RLE encoded Warp v1.1 chunk.
func unpackLZW(src []byte) ([]byte, bool) {
	if len(src) < 2 || src[0] != lzwMaxBits {
		return nil, false
	}

	d := codeDecoder{
		lr: codeReader{
			src:     src[1:],
			pos:     0,
			buf:     [lzwMaxBits]byte{},
			offset:  0,
			bits:    0,
			width:   lzwMinBits,
			maxCode: (1 << lzwMinBits) - 1,
			next:    lzwFirst,
			clear:   false,
		},
		w:       rle{out: make([]byte, 0, len(src)*capScale), last: 0, escaped: false},
		prefix:  [lzwTable]uint16{},
		suffix:  [lzwTable]byte{},
		stack:   [lzwTable]byte{},
		oldCode: 0,
		finChar: 0,
	}
	for i := range 256 {
		d.suffix[i] = byte(i)
	}

	d.oldCode = d.lr.nextCode()
	if d.oldCode < 0 || d.oldCode > math.MaxUint8 {
		return nil, false
	}
	d.finChar = byte(d.oldCode)
	if !d.w.put(d.finChar) {
		return nil, false
	}

	for {
		code := d.lr.nextCode()
		if code < 0 {
			break
		}
		if code == lzwClear {
			clear(d.prefix[:256])
			d.lr.clear = true
			d.lr.next = lzwFirst - 1
			code = d.lr.nextCode()
			if code < 0 {
				break
			}
		}
		if !d.emitString(code) || !d.add() {
			return nil, false
		}
		d.oldCode = code
	}

	return d.w.out, true
}

// lsbReader reads bits least-significant-bit first from a byte slice.
type lsbReader struct {
	src []byte // input byte slice
	pos int    // next unread byte index in src
	buf uint32 // buffered unread bits
	cnt uint   // number of valid bits currently in buf
	err bool   // true if a read ran past the end of src
}

// get reads the next bits count least-significant bits first, setting r.err on EOF or overflow.
func (r *lsbReader) get(bits uint) uint16 {
	for r.cnt < bits {
		if r.pos >= len(r.src) {
			r.err = true
			return 0
		}
		r.buf |= uint32(r.src[r.pos]) << r.cnt
		r.pos++
		r.cnt += byteBits
	}
	v := r.buf & ((1 << bits) - 1)
	r.buf >>= bits
	r.cnt -= bits
	if v > math.MaxUint16 {
		r.err = true
		return 0
	}
	return uint16(v)
}

// huffman decompresses an ARC-style Huffman and RLE encoded Warp v1.1 chunk.
func huffman(src []byte) ([]byte, bool) {
	const (
		leafMask = 0xFFFF
		eofNode  = leafMask - hufEOF
	)

	br := lsbReader{src: src, pos: 0, buf: 0, cnt: 0, err: false}
	numNodes := int(br.get(hufBits16))
	if br.err || numNodes >= hufMaxVals {
		return nil, false
	}

	var nodes [2 * hufMaxVals]uint16
	nodes[0] = eofNode
	nodes[1] = eofNode
	for i := range numNodes {
		nodes[2*i] = br.get(hufBits16)
		nodes[2*i+1] = br.get(hufBits16)
		if br.err {
			return nil, false
		}
	}

	w := rle{out: make([]byte, 0, len(src)*capScale), last: 0, escaped: false}
	for {
		val, ok := nextSymbol(&br, &nodes)
		if !ok {
			return nil, false
		}
		if val == hufEOF {
			return w.out, true
		}
		if val < 0 || val > math.MaxUint8 || !w.put(byte(val)) {
			return nil, false
		}
	}
}

// nextSymbol walks the Huffman tree one bit at a time until it reaches a leaf symbol.
func nextSymbol(br *lsbReader, nodes *[2 * hufMaxVals]uint16) (int, bool) {
	if br == nil || nodes == nil {
		return 0, false
	}

	const (
		leafBit  = 0x8000
		leafMask = 0xFFFF
	)

	node := uint16(0)
	for node&leafBit == 0 {
		idx := int(node)
		if idx >= hufMaxVals {
			return 0, false
		}
		bit := int(br.get(1))
		if br.err {
			return 0, false
		}
		node = nodes[2*idx+bit]
	}
	return leafMask - int(node), true
}
