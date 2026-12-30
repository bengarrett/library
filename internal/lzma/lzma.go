// Package lzma decodes raw LZMA streams (SDK 4.43) with no external
// dependencies.
//
// Format reference:
//   - [LZMA Specification]
//
// [LZMA Specification]: https://github.com/jljusten/LZMA-SDK/blob/master/DOC/lzma-specification.txt
package lzma

import (
	"errors"
	"math"
)

var (
	ErrFormat    = errors.New("lzma: invalid stream")
	ErrTruncated = errors.New("lzma: truncated data")
)

const (
	// Probability weights use 11-bit fixed-point numbers (0..2048).
	chanceBits = 11
	halfChance = 1 << (chanceBits - 1)
	fullChance = 1 << chanceBits
	adaptShift = 5

	// Range decoder renormalization threshold and initial seed length.
	normalizeLimit = 1 << 24
	seedBytes      = 5
	upxHeaderSize  = 2

	modeCount           = 12
	literalModeLimit    = 7
	maxContextBits      = 8
	maxPositionBits     = 4
	maxLiteralPosBits   = 4
	literalTableSize    = 0x300
	bitsPerByte         = 8
	byteMask            = 0xFF
	minMatchLength      = 2
	signShift           = 31
	topBitShift         = 7
	positionMask        = 0x07
	nibbleShift         = 4
	nibbleMask          = 0x0F
	contextSumShift     = 3
	halfDivisor         = 2
	positionBucketCount = 16
	lengthBucketCount   = 4
	distanceSlotBits    = 6
	distanceSlotCount   = 1 << distanceSlotBits
	alignBits           = 4
	alignTableSize      = 1 << alignBits
	directSlotStart     = 4
	alignedSlotStart    = 14
	directDistanceCount = 1 << (alignedSlotStart / halfDivisor)
	directWeightCount   = directDistanceCount - alignedSlotStart
	lowLengthBits       = 3
	highLengthBits      = 8
	midLengthBase       = 1 << lowLengthBits
	highLengthBase      = midLengthBase * halfDivisor
	endMarker           = math.MaxUint32
	recentCount         = 4

	// Mode transitions from the LZMA specification.
	modeSmallLimit = 4
	modeMidLimit   = 10
	modeSmallStep  = 3
	modeHighStep   = 6
	modeMatchLow   = 7
	modeMatchHigh  = 10
	modeRepeatLow  = 8
	modeRepeatHigh = 11
	modeShortLow   = 9
)

// Options holds the LZMA literal and position modeling parameters.
type Options struct {
	ContextBits         int
	PositionBits        int
	LiteralPositionBits int
}

// DecodeUPX decodes a UPX-framed LZMA stream whose first two bytes encode the
// modeling properties before the range-coded bytes.
func DecodeUPX(data []byte, size int) ([]byte, error) {
	if len(data) < upxHeaderSize {
		return nil, ErrTruncated
	}
	opts := Options{
		ContextBits:         int(data[1] & nibbleMask),
		PositionBits:        int(data[0] & positionMask),
		LiteralPositionBits: int(data[1] >> nibbleShift),
	}
	if int(data[0]>>contextSumShift) != opts.ContextBits+opts.LiteralPositionBits {
		return nil, ErrFormat
	}
	return Decode(data[upxHeaderSize:], size, opts)
}

// Decode decodes a raw LZMA range-coded stream into exactly size bytes.
func Decode(data []byte, size int, opts Options) ([]byte, error) {
	if size < 0 || !validOptions(opts) {
		return nil, ErrFormat
	}
	if size == 0 {
		return []byte{}, nil
	}
	reader, err := newRangeReader(data)
	if err != nil {
		return nil, err
	}
	dec := newDecoder(reader, size, opts)
	err = dec.run()
	if err != nil {
		return nil, err
	}
	return dec.output, nil
}

func validOptions(opts Options) bool {
	return opts.ContextBits >= 0 && opts.ContextBits <= maxContextBits &&
		opts.PositionBits >= 0 && opts.PositionBits <= maxPositionBits &&
		opts.LiteralPositionBits >= 0 && opts.LiteralPositionBits <= maxLiteralPosBits
}

type rangeReader struct {
	data      []byte
	offset    int
	rangeSize uint32
	code      uint32
	eof       bool
}

func newRangeReader(data []byte) (*rangeReader, error) {
	if len(data) < seedBytes {
		return nil, ErrTruncated
	}
	var code uint32
	for i := range seedBytes {
		code = (code << bitsPerByte) | uint32(data[i])
	}
	return &rangeReader{
		data:      data,
		offset:    seedBytes,
		rangeSize: math.MaxUint32,
		code:      code,
		eof:       false,
	}, nil
}

func (r *rangeReader) normalize() {
	for r.rangeSize < normalizeLimit {
		if r.offset >= len(r.data) {
			r.eof = true
			return
		}
		r.rangeSize <<= bitsPerByte
		r.code = (r.code << bitsPerByte) | uint32(r.data[r.offset])
		r.offset++
	}
}

func (r *rangeReader) bit(weight *uint16) int {
	r.normalize()
	bound := (r.rangeSize >> chanceBits) * uint32(*weight)
	if r.code < bound {
		r.rangeSize = bound
		*weight += (fullChance - *weight) >> adaptShift
		return 0
	}
	r.rangeSize -= bound
	r.code -= bound
	*weight -= *weight >> adaptShift
	return 1
}

func (r *rangeReader) direct(bits int) uint32 {
	var result uint32
	for range bits {
		r.normalize()
		r.rangeSize >>= 1
		r.code -= r.rangeSize
		sign := uint32(0) - (r.code >> signShift)
		r.code += r.rangeSize & sign
		result = (result << 1) | (1 - (sign & 1))
	}
	return result
}

func (r *rangeReader) tree(weights []uint16, bits int) int {
	index := 1
	for range bits {
		index = (index << 1) | r.bit(&weights[index])
	}
	return index - (1 << bits)
}

func (r *rangeReader) reverseTree(weights []uint16, offset, bits int) uint32 {
	index := 1
	var result uint32
	for i := range bits {
		bit := r.bit(&weights[offset+index])
		index = (index << 1) | bit
		if bit != 0 {
			result |= 1 << i
		}
	}
	return result
}

type lengthModel struct {
	firstChoice  uint16
	secondChoice uint16
	low          [positionBucketCount][midLengthBase]uint16
	middle       [positionBucketCount][midLengthBase]uint16
	high         [1 << highLengthBits]uint16
}

func resetWeights(weights []uint16) {
	for i := range weights {
		weights[i] = halfChance
	}
}

func (m *lengthModel) reset() {
	m.firstChoice = halfChance
	m.secondChoice = halfChance
	for i := range positionBucketCount {
		resetWeights(m.low[i][:])
		resetWeights(m.middle[i][:])
	}
	resetWeights(m.high[:])
}

func (m *lengthModel) decode(reader *rangeReader, position int) int {
	if reader.bit(&m.firstChoice) == 0 {
		return reader.tree(m.low[position][:], lowLengthBits)
	}
	if reader.bit(&m.secondChoice) == 0 {
		return midLengthBase + reader.tree(m.middle[position][:], lowLengthBits)
	}
	return highLengthBase + reader.tree(m.high[:], highLengthBits)
}

type decoder struct {
	reader       *rangeReader
	output       []byte
	limit        int
	mode         int
	recent       [recentCount]int
	positionMask int
	literalMask  int
	contextShift int

	isMatch         [modeCount][positionBucketCount]uint16
	isRepeat        [modeCount]uint16
	repeatZero      [modeCount]uint16
	repeatLong      [modeCount][positionBucketCount]uint16
	repeatFirst     [modeCount]uint16
	repeatSecond    [modeCount]uint16
	matchLength     lengthModel
	repeatLength    lengthModel
	distanceSlot    [lengthBucketCount][distanceSlotCount]uint16
	directDistance  [directWeightCount]uint16
	alignedDistance [alignTableSize]uint16
	literals        []uint16
}

func newDecoder(reader *rangeReader, size int, opts Options) *decoder {
	dec := new(decoder)
	dec.reader = reader
	dec.output = make([]byte, 0, size)
	dec.limit = size
	dec.positionMask = (1 << opts.PositionBits) - 1
	dec.literalMask = (1 << opts.LiteralPositionBits) - 1
	dec.contextShift = bitsPerByte - opts.ContextBits
	dec.literals = make([]uint16, literalTableSize<<(opts.ContextBits+opts.LiteralPositionBits))
	for i := range modeCount {
		resetWeights(dec.isMatch[i][:])
		resetWeights(dec.repeatLong[i][:])
	}
	resetWeights(dec.isRepeat[:])
	resetWeights(dec.repeatZero[:])
	resetWeights(dec.repeatFirst[:])
	resetWeights(dec.repeatSecond[:])
	dec.matchLength.reset()
	dec.repeatLength.reset()
	for i := range lengthBucketCount {
		resetWeights(dec.distanceSlot[i][:])
	}
	resetWeights(dec.directDistance[:])
	resetWeights(dec.alignedDistance[:])
	resetWeights(dec.literals)
	return dec
}

func (d *decoder) run() error {
	for len(d.output) < d.limit {
		position := len(d.output) & d.positionMask
		if d.reader.bit(&d.isMatch[d.mode][position]) == 0 {
			d.decodeLiteral()
		} else {
			done, err := d.decodeSequence(position)
			if err != nil {
				return err
			}
			if done {
				break
			}
		}
		if d.reader.eof {
			return ErrTruncated
		}
	}
	if len(d.output) != d.limit {
		return ErrFormat
	}
	return nil
}

func (d *decoder) decodeLiteral() {
	var previous byte
	if len(d.output) > 0 {
		previous = d.output[len(d.output)-1]
	}
	bucket := ((len(d.output) & d.literalMask) << (bitsPerByte - d.contextShift)) + int(previous>>d.contextShift)
	weights := d.literals[bucket*literalTableSize : (bucket+1)*literalTableSize]

	symbol := 1
	if d.mode >= literalModeLimit {
		back := d.recent[0] + 1
		if back <= len(d.output) {
			reference := int(d.output[len(d.output)-back])
			for symbol < 0x100 {
				expected := (reference >> topBitShift) & 1
				reference <<= 1
				bit := d.reader.bit(&weights[((1+expected)<<bitsPerByte)+symbol])
				symbol = (symbol << 1) | bit
				if expected != bit {
					break
				}
			}
		}
	}
	for symbol < 0x100 {
		symbol = (symbol << 1) | d.reader.bit(&weights[symbol])
	}
	d.output = append(d.output, byte(symbol&byteMask))
	d.mode = nextLiteralMode(d.mode)
}

func (d *decoder) decodeSequence(position int) (bool, error) {
	if d.reader.bit(&d.isRepeat[d.mode]) == 0 {
		length := minMatchLength + d.matchLength.decode(d.reader, position)
		distance := d.decodeDistance(length)
		if distance == endMarker {
			return true, nil
		}
		if int(distance) >= len(d.output) {
			return false, ErrFormat
		}
		d.recent[3] = d.recent[2]
		d.recent[2] = d.recent[1]
		d.recent[1] = d.recent[0]
		d.recent[0] = int(distance)
		d.mode = nextMatchMode(d.mode)
		return false, d.copyMatch(d.recent[0]+1, length)
	}
	return false, d.decodeRepeat(position)
}

func (d *decoder) decodeRepeat(position int) error {
	if d.reader.bit(&d.repeatZero[d.mode]) == 0 {
		if d.reader.bit(&d.repeatLong[d.mode][position]) == 0 {
			d.mode = nextShortMode(d.mode)
			return d.copyMatch(d.recent[0]+1, 1)
		}
	} else {
		d.rotateRecent()
	}
	length := minMatchLength + d.repeatLength.decode(d.reader, position)
	d.mode = nextRepeatMode(d.mode)
	return d.copyMatch(d.recent[0]+1, length)
}

func (d *decoder) rotateRecent() {
	if d.reader.bit(&d.repeatFirst[d.mode]) == 0 {
		d.recent[0], d.recent[1] = d.recent[1], d.recent[0]
		return
	}
	var distance int
	if d.reader.bit(&d.repeatSecond[d.mode]) == 0 {
		distance = d.recent[2]
	} else {
		distance = d.recent[3]
		d.recent[3] = d.recent[2]
	}
	d.recent[2] = d.recent[1]
	d.recent[1] = d.recent[0]
	d.recent[0] = distance
}

func (d *decoder) decodeDistance(length int) uint32 {
	bucket := min(length-minMatchLength, lengthBucketCount-1)
	slot := d.reader.tree(d.distanceSlot[bucket][:], distanceSlotBits)
	if slot < 0 {
		return endMarker
	}
	if slot < directSlotStart {
		return uint32(slot)
	}
	extraBits := (slot >> 1) - 1
	lowBit := uint32(0)
	if slot&1 != 0 {
		lowBit = 1
	}
	base := (halfDivisor | lowBit) << extraBits
	if slot < alignedSlotStart {
		offset := int(base) - slot - 1
		return base + d.reader.reverseTree(d.directDistance[:], offset, extraBits)
	}
	high := d.reader.direct(extraBits-alignBits) << alignBits
	low := d.reader.reverseTree(d.alignedDistance[:], 0, alignBits)
	return base + high + low
}

func (d *decoder) copyMatch(distance, length int) error {
	if distance <= 0 || distance > len(d.output) || len(d.output)+length > d.limit {
		return ErrFormat
	}
	for range length {
		d.output = append(d.output, d.output[len(d.output)-distance])
	}
	return nil
}

func nextLiteralMode(mode int) int {
	if mode < modeSmallLimit {
		return 0
	}
	if mode < modeMidLimit {
		return mode - modeSmallStep
	}
	return mode - modeHighStep
}

func nextMatchMode(mode int) int {
	if mode < literalModeLimit {
		return modeMatchLow
	}
	return modeMatchHigh
}

func nextRepeatMode(mode int) int {
	if mode < literalModeLimit {
		return modeRepeatLow
	}
	return modeRepeatHigh
}

func nextShortMode(mode int) int {
	if mode < literalModeLimit {
		return modeShortLow
	}
	return modeRepeatHigh
}
