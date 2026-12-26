package xpk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	nukeFlagBits   = 1  // single-bit literal/match selector
	nukePairBits   = 2  // 2-bit run-length extension code
	nukeNibbleBits = 4  // 4-bit distance index / match-length extension
	nukeWordBits   = 16 // refill width for MSB-first bit streams
	nukeDwordBits  = 32 // refill width for LSB-first nibble stream
	nukeWordBytes  = 2  // byte size of a 16-bit big-endian word
	nukeDwordBytes = 4  // byte size of a 32-bit big-endian word

	nukeMinPairCode    = 3 // value added when a 2-bit literal code is zero
	nukePairComplement = 5 // base used to invert a non-zero 2-bit literal code
	nukeMatchBase      = 7 // base used to invert a non-zero 2-bit match code
	nukeLongMatchStart = 6 // starting length when switching to 4-bit match codes
	nukeNibbleZeroAdd  = 15
	nukeNibbleBase     = 16
	nukeTableSize      = 16
)

// nukeDistance describes one entry of NUKE's 16-entry match table.
type nukeDistance struct {
	base      uint32 // offset added after reading extraBits
	extraBits uint   // number of extra MSB-first bits for the distance
	fixedLen  int    // match length, or 0 when length is read separately
}

// nukeStream serves two cursors moving toward each other across a packed chunk:
// front supplies big-endian words for the bit readers, while back supplies raw
// literal bytes from the end of the buffer.
type nukeStream struct {
	data  []byte
	front int
	back  int
}

func (s *nukeStream) readUint16() (uint16, error) {
	if s.front+nukeWordBytes > s.back {
		return 0, ErrCorrupt
	}
	v := binary.BigEndian.Uint16(s.data[s.front : s.front+nukeWordBytes])
	s.front += nukeWordBytes
	return v, nil
}

func (s *nukeStream) readUint32() (uint32, error) {
	if s.front+nukeDwordBytes > s.back {
		return 0, ErrCorrupt
	}
	v := binary.BigEndian.Uint32(s.data[s.front : s.front+nukeDwordBytes])
	s.front += nukeDwordBytes
	return v, nil
}

func (s *nukeStream) readLiteral() (byte, error) {
	if s.back <= s.front {
		return 0, ErrCorrupt
	}
	s.back--
	return s.data[s.back], nil
}

// msbBits extracts bits from the most significant end of 16-bit big-endian words.
type msbBits struct {
	stream *nukeStream
	buf    uint16
	rem    uint
}

func (b *msbBits) read(n uint) (uint32, error) {
	if n > nukeDwordBits {
		return 0, ErrCorrupt
	}
	var out uint32
	for n > 0 {
		if b.rem == 0 {
			w, err := b.stream.readUint16()
			if err != nil {
				return 0, err
			}
			b.buf = w
			b.rem = nukeWordBits
		}
		take := min(n, b.rem)
		b.rem -= take
		mask := uint32((1 << take) - 1)
		out = (out << take) | (uint32(b.buf>>b.rem) & mask)
		n -= take
	}
	return out, nil
}

// lsbBits extracts bits from the least significant end of 32-bit big-endian words.
type lsbBits struct {
	stream *nukeStream
	buf    uint32
	rem    uint
}

func (b *lsbBits) read(n uint) (uint32, error) {
	if n > nukeDwordBits {
		return 0, ErrCorrupt
	}
	var out uint32
	var shift uint
	for n > 0 {
		if b.rem == 0 {
			w, err := b.stream.readUint32()
			if err != nil {
				return 0, err
			}
			b.buf = w
			b.rem = nukeDwordBits
		}
		take := min(n, b.rem)
		mask := uint32((1 << take) - 1)
		out |= (b.buf & mask) << shift
		b.buf >>= take
		b.rem -= take
		n -= take
		shift += take
	}
	return out, nil
}

// nukeDecoder unpacks one NUKE chunk using four independent bit accumulators
// backed by the same forward stream, plus a backward literal stream.
type nukeDecoder struct {
	stream  *nukeStream
	flags   msbBits // 1-bit flags
	pairs   msbBits // 2-bit length codes
	nibbles lsbBits // 4-bit distance indices and long match extensions
	extra   msbBits // variable-width distance offsets
}

func newNukeDecoder(packed []byte) *nukeDecoder {
	s := &nukeStream{
		data:  packed,
		front: 0,
		back:  len(packed),
	}
	return &nukeDecoder{
		stream:  s,
		flags:   msbBits{stream: s, buf: 0, rem: 0},
		pairs:   msbBits{stream: s, buf: 0, rem: 0},
		nibbles: lsbBits{stream: s, buf: 0, rem: 0},
		extra:   msbBits{stream: s, buf: 0, rem: 0},
	}
}

// copyNuke unpacks a single NUKE chunk of expected uncompressed size into dst.
func copyNuke(dst *bytes.Buffer, src io.Reader, size int64) error {
	if size < 0 || size > maxChunk {
		return ErrCorrupt
	}
	packed, err := io.ReadAll(io.LimitReader(src, maxChunk+1))
	if err != nil {
		return fmt.Errorf(format, "read nuke chunk", err)
	}
	if int64(len(packed)) > maxChunk {
		return ErrCorrupt
	}
	raw, err := decodeNuke(packed, int(size))
	if err != nil {
		return err
	}
	_, err = dst.Write(raw)
	if err != nil {
		return fmt.Errorf(format, "write nuke chunk", err)
	}
	return nil
}

// decodeNuke decompresses a single NUKE chunk into a slice of length size.
func decodeNuke(packed []byte, size int) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}

	out := make([]byte, size)
	dec := newNukeDecoder(packed)

	for pos := 0; pos < size; {
		isMatch, err := dec.flags.read(nukeFlagBits)
		if err != nil {
			return nil, err
		}
		if isMatch == 0 {
			pos, err = dec.readLiterals(out, pos)
			if err != nil {
				return nil, err
			}
			if pos == size {
				break
			}
		}
		pos, err = dec.readMatch(out, pos)
		if err != nil {
			return nil, err
		}
	}

	return out, nil
}

func (d *nukeDecoder) readLiterals(out []byte, pos int) (int, error) {
	single, err := d.flags.read(nukeFlagBits)
	if err != nil {
		return 0, err
	}

	var count int
	if single == 1 {
		count = 1
	} else {
		count, err = d.readLiteralCount(len(out) - pos)
		if err != nil {
			return 0, err
		}
	}

	if count > len(out)-pos {
		return 0, ErrCorrupt
	}
	for range count {
		b, readErr := d.stream.readLiteral()
		if readErr != nil {
			return 0, readErr
		}
		out[pos] = b
		pos++
	}
	return pos, nil
}

func (d *nukeDecoder) readLiteralCount(limit int) (int, error) {
	var total int
	for {
		code, err := d.pairs.read(nukePairBits)
		if err != nil {
			return 0, err
		}
		if code != 0 {
			total += nukePairComplement - int(code)
			return total, nil
		}
		total += nukeMinPairCode
		if total > limit {
			return 0, ErrCorrupt
		}
	}
}

func (d *nukeDecoder) readMatch(out []byte, pos int) (int, error) {
	idx, err := d.nibbles.read(nukeNibbleBits)
	if err != nil {
		return 0, err
	}

	spec := nukeDistanceSpec(idx)
	offset, err := d.extra.read(spec.extraBits)
	if err != nil {
		return 0, err
	}
	distance := int(spec.base + offset)

	length := spec.fixedLen
	if length == 0 {
		length, err = d.readMatchLength(len(out) - pos)
		if err != nil {
			return 0, err
		}
	}

	if distance == 0 || distance > pos || length > len(out)-pos {
		return 0, ErrCorrupt
	}
	// Copy one byte at a time so overlapping back-references repeat correctly.
	for range length {
		out[pos] = out[pos-distance]
		pos++
	}
	return pos, nil
}

func (d *nukeDecoder) readMatchLength(limit int) (int, error) {
	code, err := d.pairs.read(nukePairBits)
	if err != nil {
		return 0, err
	}
	if code != 0 {
		return nukeMatchBase - int(code), nil
	}

	total := nukeLongMatchStart
	for {
		nib, nibErr := d.nibbles.read(nukeNibbleBits)
		if nibErr != nil {
			return 0, nibErr
		}
		if nib != 0 {
			total += nukeNibbleBase - int(nib)
			return total, nil
		}
		total += nukeNibbleZeroAdd
		if total > limit {
			return 0, ErrCorrupt
		}
	}
}

func nukeDistanceSpec(index uint32) nukeDistance {
	// Distance table derived from the XPK-NUKE variable-length code layout:
	// 0..3 decode 2-byte matches, 4..9 decode 3-byte matches, and 10..15 decode
	// variable-length matches (4 bytes and up).
	//nolint:mnd // XPK-NUKE variable-length distance lookup table.
	table := [nukeTableSize]nukeDistance{
		// 2-byte matches
		{base: 0, extraBits: 4, fixedLen: 2},
		{base: 16, extraBits: 6, fixedLen: 2},
		{base: 80, extraBits: 8, fixedLen: 2},
		{base: 336, extraBits: 9, fixedLen: 2},
		// 3-byte matches
		{base: 0, extraBits: 4, fixedLen: 3},
		{base: 16, extraBits: 7, fixedLen: 3},
		{base: 144, extraBits: 9, fixedLen: 3},
		{base: 656, extraBits: 11, fixedLen: 3},
		{base: 2704, extraBits: 13, fixedLen: 3},
		{base: 10896, extraBits: 14, fixedLen: 3},
		// 4+-byte matches
		{base: 0, extraBits: 5, fixedLen: 0},
		{base: 32, extraBits: 7, fixedLen: 0},
		{base: 160, extraBits: 9, fixedLen: 0},
		{base: 672, extraBits: 11, fixedLen: 0},
		{base: 2720, extraBits: 13, fixedLen: 0},
		{base: 10912, extraBits: 14, fixedLen: 0},
	}
	return table[index&(nukeTableSize-1)]
}
