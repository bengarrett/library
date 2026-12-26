package arj

import (
	"io"

	"github.com/bengarrett/library/internal/lzh"
)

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

	br := lzh.NewBitReader(r)
	window := make([]byte, arjWinSize)
	winPos := 0
	out := make([]byte, 0, min(size, maxCap))

	for len(out) < size {
		length := arjLength(br)
		if br.PastEOF() {
			return nil, io.ErrUnexpectedEOF
		}
		if length == 0 {
			b := byte(br.Read(literalBits) & byteMask)
			if br.PastEOF() {
				return nil, io.ErrUnexpectedEOF
			}
			out = append(out, b)
			window[winPos] = b
			winPos = (winPos + 1) & arjWinMask
			continue
		}

		dist := arjDistance(br)
		if br.PastEOF() {
			return nil, io.ErrUnexpectedEOF
		}
		out, winPos = copyMatch(out, window, winPos, dist, length+threshold-1, size)
	}

	return out, nil
}

// arjLength reads a variable-length code, returning 0 for a literal byte or a match length offset.
func arjLength(b *lzh.BitReader) int {
	var width uint
	for width < maxLenBits && b.Read(1) != 0 {
		width++
	}
	if width == 0 {
		return 0
	}
	return int(b.Read(width)) + (1 << width) - 1
}

// arjDistance reads a variable length match distance offset.
func arjDistance(b *lzh.BitReader) int {
	width := uint(minDistBits)
	for width < maxDistBits && b.Read(1) != 0 {
		width++
	}
	base := ((1 << (width - minDistBits)) - 1) << minDistBits
	return int(b.Read(width)) + base
}
