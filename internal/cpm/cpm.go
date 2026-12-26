// Package cpm holds small helpers shared by CP/M compression formats.
package cpm

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
)

// ErrFormat is returned when a null-terminated string exceeds the length limit.
var ErrFormat = errors.New("cpm: invalid string")

// Checksum calculates the 16-bit unsigned byte sum used by Crunch and Squeeze files.
func Checksum(data []byte) uint16 {
	var sum uint16
	for _, b := range data {
		sum += uint16(b)
	}
	return sum
}

// NullString reads a null-terminated 7-bit ASCII filename from br,
// clearing bit 7 as used for attribute flags on CP/M.
func NullString(br *bufio.Reader) (string, error) {
	const maxLen = 256
	const asciiMask = 0x7F
	var name bytes.Buffer
	for range maxLen {
		b, err := br.ReadByte()
		if err != nil {
			return "", fmt.Errorf("read byte: %w", err)
		}
		if b == 0 {
			return name.String(), nil
		}
		name.WriteByte(b & asciiMask)
	}
	return "", ErrFormat
}
