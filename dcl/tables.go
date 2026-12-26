//nolint:gochecknoglobals
package dcl

import "sync"

const (
	maxBits     = 13   // maximum Huffman code length in bits
	nibbleShift = 4    // shift to extract the high 4-bit repeat count
	nibbleMask  = 0x0F // masks the low 4-bit code length
	literals    = 256  // number of literal symbols
	lengths     = 16   // number of match length symbols
	distances   = 64   // number of match distance symbols
)

// huffman holds canonical Huffman lookup data.
type huffman struct {
	count   [maxBits + 1]int // number of symbols of each bit length
	symbols []int            // symbols ordered by bit length
}

// table expands packed run length bits into a canonical Huffman table.
func table(packed []byte, symbols int) huffman {
	lengths := make([]int, 0, symbols)
	for _, b := range packed {
		repeat := int(b>>nibbleShift) + 1
		bits := int(b & nibbleMask)
		for range repeat {
			lengths = append(lengths, bits)
		}
	}

	var t huffman
	t.symbols = make([]int, symbols)
	for _, length := range lengths {
		t.count[length]++
	}

	var offsets [maxBits + 1]int
	for i := 1; i < maxBits; i++ {
		offsets[i+1] = offsets[i] + t.count[i]
	}
	for sym, length := range lengths {
		if length != 0 {
			t.symbols[offsets[length]] = sym
			offsets[length]++
		}
	}
	return t
}

var litTable = sync.OnceValue(func() huffman {
	packed := []byte{
		11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8,
		9, 7, 6, 7, 8, 7, 6, 55, 8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5,
		7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8, 25, 11, 8, 11, 9, 12,
		8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27,
		44, 253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45,
		44, 173,
	}
	return table(packed, literals)
})

var lenTable = sync.OnceValue(func() huffman {
	packed := []byte{2, 35, 36, 53, 38, 23}
	return table(packed, lengths)
})

var distTable = sync.OnceValue(func() huffman {
	packed := []byte{2, 20, 53, 230, 247, 151, 248}
	return table(packed, distances)
})

var lenBase = [lengths]int{3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264}

var lenExtra = [lengths]int{0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}
