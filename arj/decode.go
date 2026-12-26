package arj

import (
	"errors"
	"io"
	"math"

	"github.com/bengarrett/library/internal/lzh"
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
	symbolTableBits   = 12 // symbol lookup table width in bits
	distanceTableBits = 8  // distance and pre-tree lookup table width in bits
	maxCodeLen        = 16 // maximum huffman code length in bits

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

func mapErr(err error) error {
	if errors.Is(err, lzh.ErrCorrupt) {
		return ErrCorrupt
	}
	return err
}

type decoder struct {
	br       *lzh.BitReader // input bit stream
	preTree  lzh.Table      // reads code lengths for the symbol table
	symbol   lzh.Table      // literal and match-length table
	distance lzh.Table      // match-distance table
	preTrees [preTrees]byte // scratch buffer for pre-tree code lengths
	symbols  [symbols]byte  // scratch buffer for symbol code lengths
}

// newDecoder initializes a decoder with reusable Huffman tables.
func newDecoder(r io.Reader) *decoder {
	return &decoder{
		br:       lzh.NewBitReader(r),
		preTree:  lzh.NewTable(preTrees, distanceTableBits),
		symbol:   lzh.NewTable(symbols, symbolTableBits),
		distance: lzh.NewTable(distances, distanceTableBits),
		preTrees: [preTrees]byte{},
		symbols:  [symbols]byte{},
	}
}

// lengths reads pre-tree or distance code lengths into dst.
func (d *decoder) lengths(dst *lzh.Table, symbols int, count uint, skipAt int) error {
	n := int(d.br.Read(count))
	if n == 0 {
		symbol := d.br.Read(count)
		if int(symbol) >= symbols {
			return ErrCorrupt
		}
		dst.Constant(symbols, symbol)
		return nil
	}

	if n > symbols {
		return ErrCorrupt
	}

	clear(d.preTrees[:symbols])
	for i := 0; i < n; {
		length := int(d.br.Read(treeInitBits))
		if length == treeExtMark {
			for d.br.Read(1) != 0 {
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
		skip := int(d.br.Read(treeSkipBits))
		for range skip {
			if i >= symbols {
				break
			}
			d.preTrees[i] = 0
			i++
		}
	}

	return mapErr(dst.Build(symbols, d.preTrees[:symbols]))
}

// block reads literal and match-length code lengths using the pre-tree table.
func (d *decoder) block() error {
	n := int(d.br.Read(symbolBits))
	if n == 0 {
		symbol := d.br.Read(symbolBits)
		if int(symbol) >= symbols {
			return ErrCorrupt
		}
		d.symbol.Constant(symbols, symbol)
		return nil
	}

	if n > symbols {
		return ErrCorrupt
	}

	clear(d.symbols[:])
	for i := 0; i < n; {
		length, err := d.preTree.Decode(d.br)
		if err != nil {
			return mapErr(err)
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
			skip = int(d.br.Read(run1Bits)) + run1Base
		default:
			skip = int(d.br.Read(symbolBits)) + run2Base
		}
		for range skip {
			if i >= symbols {
				break
			}
			d.symbols[i] = 0
			i++
		}
	}

	return mapErr(d.symbol.Build(symbols, d.symbols[:]))
}

// next reads the next block header and rebuilds the three Huffman tables.
func (d *decoder) next() (int, error) {
	size := int(d.br.Read(blockBits))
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
	p, err := d.distance.Decode(d.br)
	if err != nil {
		return 0, mapErr(err)
	}
	switch p {
	case 0:
		return 0, nil
	case 1:
		return 1, nil
	default:
		return (1 << (p - 1)) + int(d.br.Read(uint(p-1))), nil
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

		symbol, err := dec.symbol.Decode(dec.br)
		if err != nil {
			return nil, mapErr(err)
		}
		if dec.br.PastEOF() {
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
		if dec.br.PastEOF() {
			return nil, io.ErrUnexpectedEOF
		}
		length := int(symbol) - literalLimit + threshold
		out, winPos = copyMatch(out, window, winPos, dist, length, size)
	}

	return out, nil
}
