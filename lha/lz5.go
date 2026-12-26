package lha

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

const (
	lz5InitPos  = winSize - 18 // initial write offset in the sliding window
	lz5FlagBit  = 0x100        // sentinel bit checked to reload the flag byte
	lz5FlagFill = 0xFF00       // upper byte loaded with a new flag byte
	lz5HiShift  = 4            // shift for the high 4 bits of a match offset
	lz5LenMask  = 0x0F         // mask for the low 4 bits of a match length
	lz5HiMask   = 0xF0         // mask for the high 4 bits of a match offset
)

// newWindow builds the pre-populated 4KB sliding window defined by LArc LZ5.
func newWindow() []byte {
	win := make([]byte, winSize)
	pos := 0
	for i := range 256 {
		for range 13 {
			win[pos] = byte(i)
			pos++
		}
	}
	for i := range 256 {
		win[pos] = byte(i)
		pos++
	}
	for i := 255; i >= 0; i-- {
		win[pos] = byte(i)
		pos++
	}
	pos += 128
	for range 110 {
		win[pos] = ' '
		pos++
	}
	return win
}

// readByte reads one byte from br and reports false if EOF was reached.
func readByte(br *bufio.Reader, label string) (byte, bool, error) {
	b, err := br.ReadByte()
	if err == nil {
		return b, true, nil
	}
	if errors.Is(err, io.EOF) {
		return 0, false, nil
	}
	return 0, false, fmt.Errorf("lz5 read %s: %w", label, err)
}

// decodeLZ5 decompresses an LArc method lz5 stream of expected output length size.
func decodeLZ5(r io.Reader, size int) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}

	br := bufio.NewReader(r)
	win := newWindow()
	pos := lz5InitPos
	out := make([]byte, 0, min(size, preCap))

	var flags uint16
	for len(out) < size {
		// Reload the 8-bit flag mask when it runs out.
		flags >>= 1
		if (flags & lz5FlagBit) == 0 {
			b, ok, err := readByte(br, "flag")
			if err != nil || !ok {
				return out, err
			}
			flags = uint16(b) | lz5FlagFill
		}

		// Flag bit 1 means a literal byte follows.
		if (flags & 1) != 0 {
			b, ok, err := readByte(br, "literal")
			if err != nil || !ok {
				return out, err
			}
			out = append(out, b)
			win[pos] = b
			pos = (pos + 1) & winMask
			continue
		}

		// Flag bit 0 means a two-byte match reference follows.
		lowByte, ok, err := readByte(br, "match lo")
		if err != nil || !ok {
			return out, err
		}
		highByte, ok, err := readByte(br, "match hi")
		if err != nil || !ok {
			return out, err
		}

		offset := int(lowByte) | ((int(highByte) & lz5HiMask) << lz5HiShift)
		length := (int(highByte) & lz5LenMask) + threshold
		out, pos = matchLZ5(out, win, pos, offset, length, size)
	}

	return out, nil
}

// matchLZ5 copies length bytes starting at offset in win into out, stopping at size.
func matchLZ5(out, win []byte, pos, offset, length, size int) ([]byte, int) {
	for k := range length {
		if len(out) >= size {
			break
		}
		b := win[(offset+k)&winMask]
		out = append(out, b)
		win[pos] = b
		pos = (pos + 1) & winMask
	}
	return out, pos
}
