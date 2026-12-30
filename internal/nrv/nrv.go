// Package nrv decompresses UCL/NRV streams used by UPX executables.
//
// Format reference:
//   - [UCL] (NRV2B, NRV2D, NRV2E decompression specification)
//
// [UCL]: https://www.oberhumer.com/opensource/ucl/
package nrv

import (
	"encoding/binary"
	"errors"
)

var (
	ErrFormat    = errors.New("nrv: invalid stream")
	ErrTruncated = errors.New("nrv: truncated data")
	ErrWidth     = errors.New("nrv: unsupported bit width")
)

// Variant selects which UCL/NRV revision to decode.
// B, D, and E are the algorithm revisions defined by UCL and UPX.
type Variant int

const (
	// VariantB is the default NRV2B encoding with simple match-length codes.
	VariantB Variant = iota
	// VariantD is the NRV2D encoding, which packs one length bit into the distance.
	VariantD
	// VariantE is the NRV2E encoding, which uses tuned length codes for tighter output.
	VariantE
)

// Bit buffer widths used by NRV streams.
const (
	Bits8  = 8
	Bits16 = 16
	Bits32 = 32
)

const (
	endOfStream = 0xFFFFFFFF

	// Matches farther back than these limits encode one extra byte of length.
	longDistanceLimitB  = 0xD00
	longDistanceLimitDE = 0x500

	// A decoded distance code of 2 reuses the previous match distance.
	reuseLastDistance = 2
	// New match distances subtract this bias before combining with the low byte.
	distanceHeaderBias = 3

	extraLengthBias  = 2
	extraLengthBiasE = 3
	twoBitScale      = 2
	maxOutput        = 16 << 20
)

type bitReader struct {
	data   []byte
	offset int
	width  int
	buffer uint32
	left   int
}

func (r *bitReader) nextBit() (uint32, error) {
	if r.left == 0 {
		err := r.refill()
		if err != nil {
			return 0, err
		}
	}
	r.left--
	return (r.buffer >> r.left) & 1, nil
}

func (r *bitReader) refill() error {
	size := r.width / Bits8
	if r.offset+size > len(r.data) {
		return ErrTruncated
	}
	switch r.width {
	case Bits8:
		r.buffer = uint32(r.data[r.offset])
	case Bits16:
		r.buffer = uint32(binary.LittleEndian.Uint16(r.data[r.offset : r.offset+2]))
	case Bits32:
		r.buffer = binary.LittleEndian.Uint32(r.data[r.offset : r.offset+4])
	default:
		return ErrWidth
	}
	r.offset += size
	r.left = r.width
	return nil
}

func (r *bitReader) nextByte() (byte, error) {
	if r.offset >= len(r.data) {
		return 0, ErrTruncated
	}
	value := r.data[r.offset]
	r.offset++
	return value, nil
}

// Decode decompresses an NRV stream into exactly size bytes.
func Decode(src []byte, size int, variant Variant, width int) ([]byte, error) {
	if size < 0 || size > maxOutput {
		return nil, ErrFormat
	}
	reader := &bitReader{
		data:   src,
		offset: 0,
		width:  width,
		buffer: 0,
		left:   0,
	}
	out := make([]byte, 0, size)
	lastDistance := uint32(1)

	for {
		var err error
		out, err = copyLiterals(reader, out, size)
		if err != nil {
			return nil, err
		}
		distance, carryBit, done, err := readDistance(reader, variant, lastDistance)
		if err != nil {
			return nil, err
		}
		if done {
			break
		}
		lastDistance = distance
		length, err := readLength(reader, variant, distance, carryBit)
		if err != nil {
			return nil, err
		}
		out, err = copyMatch(out, int(distance), length, size)
		if err != nil {
			return nil, err
		}
	}
	if len(out) != size {
		return nil, ErrFormat
	}
	return out, nil
}

func copyLiterals(reader *bitReader, out []byte, limit int) ([]byte, error) {
	for {
		flag, err := reader.nextBit()
		if err != nil {
			return nil, err
		}
		if flag == 0 {
			return out, nil
		}
		literal, err := reader.nextByte()
		if err != nil {
			return nil, err
		}
		if len(out) >= limit {
			return nil, ErrFormat
		}
		out = append(out, literal)
	}
}

// readDistance returns the match distance, a carry bit used by revisions D and
// E for length decoding, and done=true when the stream reaches its end marker.
func readDistance(reader *bitReader, variant Variant, lastDistance uint32) (uint32, uint32, bool, error) {
	var code uint32
	var err error
	if variant == VariantB {
		code, err = readVarInt(reader)
	} else {
		code, err = readSkewedVarInt(reader)
	}
	if err != nil {
		return 0, 0, false, err
	}
	if code == reuseLastDistance {
		if variant == VariantB {
			return lastDistance, 0, false, nil
		}
		carry, err := reader.nextBit()
		if err != nil {
			return 0, 0, false, err
		}
		return lastDistance, carry, false, nil
	}
	low, err := reader.nextByte()
	if err != nil {
		return 0, 0, false, err
	}
	combined := (code-distanceHeaderBias)<<Bits8 + uint32(low)
	if combined == endOfStream {
		return 0, 0, true, nil
	}
	if variant == VariantB {
		return combined + 1, 0, false, nil
	}
	// Revisions D and E store an inverted length bit in the lowest distance bit.
	carry := (combined ^ endOfStream) & 1
	return (combined >> 1) + 1, carry, false, nil
}

func readLength(reader *bitReader, variant Variant, distance, carryBit uint32) (int, error) {
	if variant == VariantE {
		return readLengthE(reader, distance, carryBit)
	}
	high := carryBit
	if variant == VariantB {
		var err error
		high, err = reader.nextBit()
		if err != nil {
			return 0, err
		}
	}
	low, err := reader.nextBit()
	if err != nil {
		return 0, err
	}
	length := high*twoBitScale + low
	if length == 0 {
		extra, err := readVarInt(reader)
		if err != nil {
			return 0, err
		}
		length = extra + extraLengthBias
	}
	limit := uint32(longDistanceLimitDE)
	if variant == VariantB {
		limit = longDistanceLimitB
	}
	if distance > limit {
		length++
	}
	return int(length) + 1, nil
}

func readLengthE(reader *bitReader, distance, carryBit uint32) (int, error) {
	length, err := decodeLengthE(reader, carryBit)
	if err != nil {
		return 0, err
	}
	if distance > longDistanceLimitDE {
		length++
	}
	return int(length) + 1, nil
}

func decodeLengthE(reader *bitReader, carryBit uint32) (uint32, error) {
	if carryBit != 0 {
		bit, err := reader.nextBit()
		if err != nil {
			return 0, err
		}
		return 1 + bit, nil
	}
	short, err := reader.nextBit()
	if err != nil {
		return 0, err
	}
	if short != 0 {
		bit, err := reader.nextBit()
		if err != nil {
			return 0, err
		}
		return extraLengthBiasE + bit, nil
	}
	extra, err := readVarInt(reader)
	if err != nil {
		return 0, err
	}
	return extra + extraLengthBiasE, nil
}

// readVarInt decodes a prefix-free integer where each data bit is followed by
// a stop bit (1 ends the value, 0 continues).
func readVarInt(reader *bitReader) (uint32, error) {
	value := uint32(1)
	for {
		bit, err := reader.nextBit()
		if err != nil {
			return 0, err
		}
		value = (value << 1) | bit
		stop, err := reader.nextBit()
		if err != nil {
			return 0, err
		}
		if stop != 0 {
			return value, nil
		}
	}
}

// readSkewedVarInt decodes the modified variable-length distance code used by
// revisions D and E.
func readSkewedVarInt(reader *bitReader) (uint32, error) {
	value := uint32(1)
	for {
		bit, err := reader.nextBit()
		if err != nil {
			return 0, err
		}
		value = (value << 1) | bit
		stop, err := reader.nextBit()
		if err != nil {
			return 0, err
		}
		if stop != 0 {
			return value, nil
		}
		extra, err := reader.nextBit()
		if err != nil {
			return 0, err
		}
		value = ((value - 1) << 1) | extra
	}
}

func copyMatch(out []byte, distance, length, limit int) ([]byte, error) {
	if distance <= 0 || distance > len(out) || len(out)+length > limit {
		return nil, ErrFormat
	}
	for range length {
		out = append(out, out[len(out)-distance])
	}
	return out, nil
}
