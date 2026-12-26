package arc

import (
	"bytes"
	"fmt"
	"io"

	"github.com/bengarrett/library/rle90"
)

const (
	oldTabSize    = 4096   // dictionary capacity for 12-bit codes
	noPredecessor = 0xFFFF // marks an entry with no previous code
	mask16        = 0xFFFF // keeps hash values within 16 bits
	tableMask     = 0x0FFF // keeps table indexes within 0-4095
)

// uncrunched decompresses data using these SEA ARC methods:
//
//   - Method 5: LZW packing old style
//   - Method 6: LZW packing new style
//   - Method 7: LZW packing with an improved hash
//
// [LZW]: https://fileformats.archiveteam.org/wiki/LZW
func (m Method) uncrunched(r io.Reader) ([]byte, error) {
	if m < Crunched5 || m > Crunched7 {
		return nil, fmt.Errorf(format, "uncrunched read", ErrMethod)
	}

	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf(format, "uncrunched read", err)
	}
	if len(data) == 0 {
		return nil, nil
	}

	hashFn := repeatFn
	if m == Crunched7 {
		hashFn = crunched7Fn
	}

	entries := allocate(hashFn)
	cr := codeReader{data: data, pos: 0, odd: false}
	out, err := entries.decode(&cr, hashFn)
	if err != nil {
		return nil, err
	}

	if m == Crunched6 || m == Crunched7 {
		return rle90.Decode(out), nil
	}
	return out, nil
}

type hashFunc func(predecessor uint16, follower byte) uint16

// repeatFn calculates the hash for ARC Method 5 and 6.
func repeatFn(predecessor uint16, follower byte) uint16 {
	const (
		floor  = 0x0800
		rshift = 6
	)
	local := (uint32(predecessor+uint16(follower)) | floor) & mask16
	local *= local
	return uint16((local >> rshift) & tableMask)
}

// crunched7Fn calculates the faster hash used in ARC Method 7.
func crunched7Fn(predecessor uint16, follower byte) uint16 {
	const scrambler = 15073
	return uint16(((uint32(predecessor+uint16(follower)) & mask16) * scrambler) & tableMask)
}

type entry struct {
	used        bool   // whether this slot holds a dictionary entry
	follower    byte   // final byte appended by this entry
	next        uint16 // next slot index in the collision chain
	predecessor uint16 // previous dictionary code
}

type entries []entry

// allocate the dictionary table and seeds it with all 256 byte literals.
func allocate(fn hashFunc) entries {
	e := make(entries, oldTabSize)
	for i := range 256 {
		e.update(fn, noPredecessor, byte(i))
	}
	return e
}

// eol is the end of list.
func (e entries) eol(index uint16) uint16 {
	for e[index].next != 0 {
		index = e[index].next
	}
	return index
}

// lookup finds the dictionary table index for a predecessor and follower.
func (e entries) lookup(fn hashFunc, predecessor uint16, follower byte) uint16 {
	local := fn(predecessor, follower)
	if !e[local].used {
		return local
	}

	last := e.eol(local)
	const probe = 101
	next := (last + probe) & tableMask
	for e[next].used {
		next = (next + 1) & tableMask
	}
	e[last].next = next
	return next
}

// update adds a new string entry with its predecessor and follower.
func (e entries) update(fn hashFunc, predecessor uint16, follower byte) {
	idx := e.lookup(fn, predecessor, follower)
	e[idx] = entry{
		used:        true,
		follower:    follower,
		next:        0,
		predecessor: predecessor,
	}
}

// expand walks a dictionary chain into stack and returns its first byte and updated stack.
func (e entries) expand(next, prevCode int, b byte, stack []byte) (byte, []byte, error) {
	if !e[next].used {
		next = prevCode
		stack = append(stack, b)
	}

	for e[next].predecessor != noPredecessor {
		if len(stack) >= oldTabSize {
			return 0, nil, ErrCorrupt
		}

		stack = append(stack, e[next].follower)
		next = int(e[next].predecessor)
	}
	b = e[next].follower
	stack = append(stack, b)
	return b, stack, nil
}

// codeReader unpacks 12-bit code pairs from a byte stream.
type codeReader struct {
	data []byte // packed 12-bit code stream
	pos  int    // current byte index in data
	odd  bool   // true when reading the second code in a 3-byte pair
}

// next returns the next 12-bit code from the byte stream, or false at EOF.
func (cr *codeReader) next() (int, bool) {
	const (
		shift    = 4
		rshift   = 4
		lowMask  = 0x0f
		lowShift = 8
	)
	if cr.pos+1 >= len(cr.data) {
		return -1, false
	}

	if !cr.odd {
		code := (int(cr.data[cr.pos]) << shift) | (int(cr.data[cr.pos+1]) >> rshift)
		cr.pos++
		cr.odd = true
		return code, true
	}

	code := (int(cr.data[cr.pos]&lowMask) << lowShift) | int(cr.data[cr.pos+1])
	cr.pos += 2
	cr.odd = false
	return code, true
}

// decode reads 12-bit codes from cr and expands them using the dictionary and hashFn.
func (e entries) decode(cr *codeReader, hashFn hashFunc) ([]byte, error) {
	const charCnt = 256
	codeCount := oldTabSize - charCnt

	prevCode, ok := cr.next()
	if !ok || prevCode < 0 || prevCode >= oldTabSize || !e[prevCode].used {
		return nil, fmt.Errorf(format, fmt.Sprintf("invalid initial code %d", prevCode), ErrCorrupt)
	}

	b := e[prevCode].follower
	var buf bytes.Buffer
	buf.WriteByte(b)

	stack := make([]byte, 0, oldTabSize)
	for {
		next, ok := cr.next()
		if !ok || next < 0 || next >= oldTabSize {
			return buf.Bytes(), nil
		}

		var err error
		b, stack, err = e.expand(next, prevCode, b, stack[:0])
		if err != nil {
			return nil, err
		}

		for len(stack) > 0 {
			n := len(stack) - 1
			buf.WriteByte(stack[n])
			stack = stack[:n]
		}

		if codeCount > 0 {
			e.update(hashFn, uint16(prevCode), b)
			codeCount--
		}
		prevCode = next
	}
}
