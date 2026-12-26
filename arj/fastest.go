package arj

import "io"

const (
	maxLenBits  = 7    // maximum extra bits for match length
	minDistBits = 9    // minimum bits for match distance
	maxDistBits = 13   // maximum bits for match distance
	literalBits = 8    // bits per literal byte
	byteMask    = 0xFF // mask for a single byte
)

// fastest decompresses ARJ method 4.
func fastest(r io.Reader, size int) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}

	br := newBitReader(r)
	window := make([]byte, arjWinSize)
	winPos := 0
	out := make([]byte, 0, min(size, maxCap))

	for len(out) < size {
		length := br.length()
		if br.pastEOF {
			return nil, io.ErrUnexpectedEOF
		}
		if length == 0 {
			b := byte(br.next(literalBits) & byteMask)
			if br.pastEOF {
				return nil, io.ErrUnexpectedEOF
			}
			out = append(out, b)
			window[winPos] = b
			winPos = (winPos + 1) & arjWinMask
			continue
		}

		dist := br.distance()
		if br.pastEOF {
			return nil, io.ErrUnexpectedEOF
		}
		out, winPos = copyMatch(out, window, winPos, dist, length+threshold-1, size)
	}

	return out, nil
}

// length reads a variable-length code, returning 0 for a literal byte or a match length offset.
func (b *bitReader) length() int {
	var width uint
	for width < maxLenBits && b.next(1) != 0 {
		width++
	}
	if width == 0 {
		return 0
	}
	return int(b.next(width)) + (1 << width) - 1
}

// distance reads a variable length match distance offset.
func (b *bitReader) distance() int {
	width := uint(minDistBits)
	for width < maxDistBits && b.next(1) != 0 {
		width++
	}
	base := ((1 << (width - minDistBits)) - 1) << minDistBits
	return int(b.next(width)) + base
}
