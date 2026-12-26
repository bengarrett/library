package dwc

const (
	byteBits    = 8            // bits per byte
	initBits    = 9            // initial LZW code width
	maxBits     = 14           // maximum LZW code width
	maxCodes    = 1 << maxBits // dictionary capacity
	firstCode   = 256          // first non-literal dictionary code
	flagMask    = 0x1FF        // interval mask for control flags
	flagBits    = 3            // width of control flag
	byteMask    = 0xFF         // mask for literal byte values
	maxPrealloc = 1 << 20      // cap initial output slice capacity
	noCode      = ^uint32(0)   // sentinel for no previous code
)

// bitReader reads bits from the highest bit first.
type bitReader struct {
	src  []byte // input byte slice
	pos  int    // next byte index in src
	buf  uint32 // buffered unread bits
	bits int    // number of valid bits in buf
}

// read returns the next n bits from the stream, or false if input ends early.
func (r *bitReader) read(n int) (uint32, bool) {
	for r.bits < n {
		if r.pos >= len(r.src) {
			return 0, false
		}
		r.buf = (r.buf << byteBits) | uint32(r.src[r.pos])
		r.pos++
		r.bits += byteBits
	}
	r.bits -= n
	return (r.buf >> r.bits) & ((1 << n) - 1), true
}

// decoder holds the LZW dictionary and bit reader state.
type decoder struct {
	br        bitReader        // input bit stream
	prefix    [maxCodes]uint32 // parent code for each entry
	suffix    [maxCodes]byte   // trailing byte for each entry
	stack     [maxCodes]byte   // scratch buffer for reversed output bytes
	codeSize  int              // current code width in bits
	nextCode  uint32           // next dictionary slot to assign
	prevCode  uint32           // previous decoded code
	firstChar byte             // first byte of the previous decoded sequence
}

// reset restores the dictionary state to its initial code width.
func (d *decoder) reset() {
	d.codeSize = initBits
	d.nextCode = firstCode
	d.prevCode = noCode
}

// decode expands code onto the scratch stack and returns its depth.
func (d *decoder) decode(code uint32) (int, error) {
	var depth int
	current := code
	if current == d.nextCode && d.prevCode != noCode {
		d.stack[depth] = d.firstChar
		depth++
		current = d.prevCode
	} else if current >= d.nextCode {
		return 0, ErrCorrupt
	}

	for current >= firstCode {
		if depth >= len(d.stack) {
			return 0, ErrCorrupt
		}
		d.stack[depth] = d.suffix[current]
		depth++
		current = d.prefix[current]
		if current == noCode {
			return 0, ErrCorrupt
		}
	}
	d.firstChar = byte(current & byteMask)
	d.stack[depth] = d.firstChar
	depth++
	return depth, nil
}

// add records the latest dictionary entry and handles periodic reset flags.
func (d *decoder) add(end bool) (bool, error) {
	if d.prevCode == noCode || d.nextCode >= maxCodes {
		return false, nil
	}
	d.prefix[d.nextCode] = d.prevCode
	d.suffix[d.nextCode] = d.firstChar
	d.nextCode++

	if d.nextCode&flagMask != flagMask {
		return false, nil
	}

	flag, ok := d.br.read(flagBits)
	if !ok {
		if end {
			return false, nil
		}
		return false, ErrCorrupt
	}
	switch flag {
	case 0:
		if d.nextCode == (1<<d.codeSize)-1 && d.codeSize < maxBits {
			d.codeSize++
		}
		return false, nil
	case 1:
		d.reset()
		return true, nil
	default:
		return false, ErrCorrupt
	}
}

// unshrink decompresses a stream of the given size.
func unshrink(src []byte, size int) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}

	d := &decoder{
		br:        bitReader{src: src, pos: 0, buf: 0, bits: 0},
		prefix:    [maxCodes]uint32{},
		suffix:    [maxCodes]byte{},
		stack:     [maxCodes]byte{},
		codeSize:  initBits,
		nextCode:  firstCode,
		prevCode:  noCode,
		firstChar: 0,
	}
	for i := range firstCode {
		d.suffix[i] = byte(i)
	}

	out := make([]byte, 0, min(size, maxPrealloc))
	for len(out) < size {
		code, ok := d.br.read(d.codeSize)
		if !ok {
			break
		}
		depth, err := d.decode(code)
		if err != nil {
			return nil, err
		}
		for depth > 0 && len(out) < size {
			depth--
			out = append(out, d.stack[depth])
		}
		reset, err := d.add(len(out) >= size)
		if err != nil {
			return nil, err
		}
		if !reset {
			d.prevCode = code
		}
	}

	if len(out) != size {
		return nil, ErrCorrupt
	}
	return out, nil
}
