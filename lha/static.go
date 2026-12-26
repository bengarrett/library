package lha

import (
	"errors"
	"io"
	"math"

	"github.com/bengarrett/library/internal/lzh"
)

const (
	// Dictionary bit widths by method.
	lh4Bits = 12
	lh5Bits = 13
	lh6Bits = 15
	lh7Bits = 16

	// Table sizes and symbol limits.
	charSymbols = 510 // 256 literals + 254 match lengths
	codeSymbols = 19  // symbols in the code-length and position tables
	maxCodeLen  = 16  // maximum Huffman code length in bits
	blockBits   = 16  // bit width of a block symbol count
	threshold   = 3   // minimum match length

	// Table lookup and header bit widths.
	charBits     = 9  // bit width of the character table count
	codeBits     = 5  // bit width of the code-length table count
	posBitsSmall = 4  // position table bit width for lh4 and lh5
	posBitsLarge = 5  // position table bit width for lh6 and lh7
	charLookup   = 12 // direct lookup bits for the character table
	posLookup    = 8  // direct lookup bits for the code-length and position tables

	// Code-length run encoding.
	lenInitBits = 3  // initial bit width for reading a code length
	lenExtMark  = 7  // value indicating extra 1-bits extend the length
	lenSkipAt   = 3  // index where a zero-length skip count follows
	lenSkipBits = 2  // bit width of the code-length skip count
	charSkipMax = 2  // highest symbol that encodes a run of zero lengths
	skip1Bits   = 4  // bit width of a medium zero-length run
	skip1Bias   = 3  // base length for a medium zero-length run
	skip2Bias   = 20 // base length for a long zero-length run
)

func mapErr(err error) error {
	if errors.Is(err, lzh.ErrCorrupt) {
		return ErrCorrupt
	}
	return err
}

// staticDecoder holds the bit reader and Huffman tables for lh4 to lh7 streams.
type staticDecoder struct {
	br         *lzh.BitReader    // input bit stream
	code       lzh.Table         // code-length lookup table
	character  lzh.Table         // literal and match-length lookup table
	position   lzh.Table         // match position lookup table
	positions  [codeSymbols]byte // bit lengths for code and position
	characters [charSymbols]byte // bit lengths for character
}

// newStaticDecoder initializes a decoder for static Huffman LHA streams.
func newStaticDecoder(r io.Reader) *staticDecoder {
	return &staticDecoder{
		br:         lzh.NewBitReader(r),
		code:       lzh.NewTable(codeSymbols, posLookup),
		character:  lzh.NewTable(charSymbols, charLookup),
		position:   lzh.NewTable(codeSymbols, posLookup),
		positions:  [codeSymbols]byte{},
		characters: [charSymbols]byte{},
	}
}

// lengths reads a code-length or position Huffman table into dst.
func (d *staticDecoder) lengths(dst *lzh.Table, limit int, bits uint, skipAt int) error {
	if dst == nil {
		return ErrCorrupt
	}
	count := int(d.br.Read(bits))
	if count == 0 {
		symbol := d.br.Read(bits)
		if int(symbol) >= limit {
			return ErrCorrupt
		}
		dst.Constant(limit, symbol)
		return nil
	}

	if count > limit {
		return ErrCorrupt
	}
	clear(d.positions[:limit])
	for i := 0; i < count; {
		length, err := d.codeLen()
		if err != nil {
			return err
		}
		d.positions[i] = byte(min(max(length, 0), math.MaxUint8))
		i++
		if i == skipAt {
			skip := int(d.br.Read(lenSkipBits))
			i = min(i+skip, limit)
		}
	}

	return mapErr(dst.Build(limit, d.positions[:limit]))
}

// codeLen reads one code length from the stream.
func (d *staticDecoder) codeLen() (int, error) {
	length := int(d.br.Read(lenInitBits))
	if length != lenExtMark {
		return length, nil
	}
	for d.br.Read(1) != 0 {
		length++
		if length > maxCodeLen {
			return 0, ErrCorrupt
		}
	}
	return length, nil
}

// charLens reads the literal and match-length Huffman table.
func (d *staticDecoder) charLens() error {
	count := int(d.br.Read(charBits))
	if count > charSymbols {
		return ErrCorrupt
	}
	if count == 0 {
		symbol := d.br.Read(charBits)
		if int(symbol) >= charSymbols {
			return ErrCorrupt
		}
		d.character.Constant(charSymbols, symbol)
		return nil
	}

	clear(d.characters[:])
	for i := 0; i < count; {
		symbol, err := d.code.Decode(d.br)
		if err != nil {
			return mapErr(err)
		}
		if symbol > charSkipMax {
			symbol = min(max(symbol, 0), math.MaxUint8)
			d.characters[i] = byte(symbol - charSkipMax)
			i++
			continue
		}
		var skip int
		switch symbol {
		case 0:
			skip = 1
		case 1:
			skip = int(d.br.Read(skip1Bits)) + skip1Bias
		default:
			skip = int(d.br.Read(charBits)) + skip2Bias
		}
		i = min(i+skip, charSymbols)
	}

	return mapErr(d.character.Build(charSymbols, d.characters[:]))
}

// block reads the next block size and rebuilds the block's Huffman tables.
func (d *staticDecoder) block(limit int, bits uint) (int, error) {
	blockSize := int(d.br.Read(blockBits))
	if blockSize == 0 {
		return 0, nil
	}

	err := d.lengths(&d.code, codeSymbols, codeBits, lenSkipAt)
	if err != nil {
		return 0, err
	}

	err = d.charLens()
	if err != nil {
		return 0, err
	}

	err = d.lengths(&d.position, limit, bits, -1)
	if err != nil {
		return 0, err
	}

	return blockSize, nil
}

// distance returns the match distance read from the position table.
func (d *staticDecoder) distance() (int, error) {
	pos, err := d.position.Decode(d.br)
	if err != nil {
		return 0, mapErr(err)
	}
	switch pos {
	case 0:
		return 0, nil
	case 1:
		return 1, nil
	default:
		return (1 << (pos - 1)) + int(d.br.Read(uint(pos-1))), nil
	}
}

// copyMatch copies length bytes from window starting distance bytes back into dst.
func copyMatch(dst, window []byte, pos, distance, length, size int) ([]byte, int) {
	mask := len(window) - 1
	for range length {
		if len(dst) >= size {
			break
		}
		b := window[(pos-distance-1)&mask]
		dst = append(dst, b)
		window[pos] = b
		pos = (pos + 1) & mask
	}
	return dst, pos
}

// static decompresses an LHA lh4, lh5, lh6, or lh7 stream of expected length size.
func static(r io.Reader, size int, dictionary uint) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}

	limit := int(dictionary + 1)
	bits := uint(posBitsSmall)
	if dictionary > lh5Bits {
		bits = posBitsLarge
	}

	winSize := 1 << dictionary
	mask := winSize - 1
	window := make([]byte, winSize)
	pos := 0

	decoder := newStaticDecoder(r)
	dst := make([]byte, 0, min(size, preCap))

	var blockSize int
	for len(dst) < size {
		if blockSize == 0 {
			var err error
			blockSize, err = decoder.block(limit, bits)
			if err != nil {
				return nil, err
			}
			if blockSize == 0 {
				break
			}
		}
		blockSize--

		symbol, err := decoder.character.Decode(decoder.br)
		if err != nil {
			return nil, mapErr(err)
		}
		if decoder.br.PastEOF() {
			return nil, io.ErrUnexpectedEOF
		}
		if symbol < literals {
			b := byte(symbol)
			dst = append(dst, b)
			window[pos] = b
			pos = (pos + 1) & mask
			continue
		}

		distance, err := decoder.distance()
		if err != nil {
			return nil, err
		}
		if decoder.br.PastEOF() {
			return nil, io.ErrUnexpectedEOF
		}
		dst, pos = copyMatch(dst, window, pos, distance, int(symbol)-literals+threshold, size)
	}

	return dst, nil
}
