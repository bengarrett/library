package dms

import (
	"encoding/binary"
	"fmt"
)

const (
	rleEscape   = 0x90
	rleLong     = 0xFF
	trackNoZero = 0x01
	trackRLE    = 0x04
)

type decoder struct {
	q *quick
	m *medium
	d *deep
	h *heavy
}

func (dec *decoder) reset() {
	dec.q = nil
	dec.m = nil
	dec.d = nil
	dec.h = nil
}

func (dec *decoder) quick() *quick {
	if dec.q == nil {
		dec.q = newQuick()
	}
	return dec.q
}

func (dec *decoder) medium() *medium {
	if dec.m == nil {
		dec.m = newMedium()
	}
	return dec.m
}

func (dec *decoder) deep() *deep {
	if dec.d == nil {
		dec.d = newDeep()
	}
	return dec.d
}

func (dec *decoder) heavy() *heavy {
	if dec.h == nil {
		dec.h = newHeavy()
	}
	return dec.h
}

// needsRLE reports whether the track needs a final run-length unpacking step.
func needsRLE(m Mode, flags byte) bool {
	switch m {
	case Store, RLE:
		return false
	case Heavy1, Heavy2:
		return flags&trackRLE != 0
	case Quick, Medium, Deep:
		// Modes 2-4 always run an RLE pass, even when rleLen == unpLen.
		return true
	default:
		return false
	}
}

// decode unpacks track data using the settings in th and resets state when required.
func (dec *decoder) decode(src []byte, th *trackHeader) ([]byte, error) {
	var (
		stage []byte
		err   error
	)
	switch th.mode {
	case Store:
		// Stored tracks may leave rleLen as 0.
		stage = src
	case RLE:
		stage, err = unpackRLE(src, th.unpLen)
	case Quick:
		stage, err = dec.quick().unpack(src, th.rleLen)
	case Medium:
		stage, err = dec.medium().unpack(src, th.rleLen)
	case Deep:
		stage, err = dec.deep().unpack(src, th.rleLen)
	case Heavy1, Heavy2:
		stage, err = dec.heavy().unpack(src, th)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, th.mode)
	}
	if err != nil {
		return nil, err
	}
	if needsRLE(th.mode, th.flags) {
		stage, err = unpackRLE(stage, th.unpLen)
		if err != nil {
			return nil, err
		}
	}
	if th.flags&trackNoZero == 0 {
		dec.reset()
	}
	return stage, nil
}

// readRLERun reads the byte to repeat and how many times to repeat it.
func readRLERun(src []byte, index int) (byte, int, int, error) {
	if index >= len(src) {
		return 0, 0, 0, fmt.Errorf("%w: truncated rle count", ErrInvalid)
	}
	count := int(src[index])
	index++
	if count == 0 {
		return rleEscape, 1, index, nil
	}
	if index >= len(src) {
		return 0, 0, 0, fmt.Errorf("%w: truncated rle value", ErrInvalid)
	}
	val := src[index]
	index++
	if count == rleLong {
		if index+2 > len(src) {
			return 0, 0, 0, fmt.Errorf("%w: truncated rle long count", ErrInvalid)
		}
		count = int(binary.BigEndian.Uint16(src[index : index+2]))
		index += 2
	}
	return val, count, index, nil
}

// unpackRLE expands repeated bytes marked by 0x90 and checks the final size.
func unpackRLE(src []byte, size int) ([]byte, error) {
	capHint := size
	if capHint <= 0 || capHint > maxTrackBytes {
		capHint = len(src)
	}
	out := make([]byte, 0, capHint)
	for i := 0; i < len(src); {
		val := src[i]
		i++
		count := 1
		if val == rleEscape {
			var err error
			val, count, i, err = readRLERun(src, i)
			if err != nil {
				return nil, err
			}
		}
		if len(out)+count > maxTrackBytes {
			return nil, fmt.Errorf("%w: rle output exceeds limit", ErrInvalid)
		}
		for range count {
			out = append(out, val)
		}
	}
	if size > 0 && len(out) != size {
		return nil, fmt.Errorf("%w: rle length mismatch: got %d, want %d", ErrInvalid, len(out), size)
	}
	return out, nil
}
