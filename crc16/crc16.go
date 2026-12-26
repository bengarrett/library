// Package crc16 computes CRC-16 checksums.
// Checksum uses the 0xA001 reversed polynomial used by LHA, ARC, ZOO, and DWC archives.
// ChecksumCCITT uses the 0x1021 CCITT/XMODEM polynomial used by LBR archives.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
//nolint:gochecknoglobals
package crc16

import "sync"

const (
	poly     = 0xA001
	byteBits = 8
)

var table = sync.OnceValue(func() [256]uint16 {
	var t [256]uint16
	for i := range t {
		crc := uint16(i)
		for range byteBits {
			if (crc & 1) != 0 {
				crc = (crc >> 1) ^ poly
			} else {
				crc >>= 1
			}
		}
		t[i] = crc
	}
	return t
})

// Checksum calculates the CRC-16 checksum of data using the 0xA001 reversed polynomial.
func Checksum(data []byte) uint16 {
	tbl := table()
	var crc uint16
	for _, b := range data {
		crc = (crc >> byteBits) ^ tbl[byte(crc)^b]
	}
	return crc
}

const (
	ccittPoly = 0x1021
	highBit   = 0x8000
)

var ccittTable = sync.OnceValue(func() [256]uint16 {
	var t [256]uint16
	for i := range t {
		crc := uint16(i) << byteBits
		for range byteBits {
			if (crc & highBit) != 0 {
				crc = (crc << 1) ^ ccittPoly
			} else {
				crc <<= 1
			}
		}
		t[i] = crc
	}
	return t
})

// ChecksumCCITT calculates the CCITT/XMODEM CRC-16 checksum of data using the 0x1021 polynomial.
func ChecksumCCITT(data []byte) uint16 {
	tbl := ccittTable()
	var crc uint16
	for _, b := range data {
		crc = (crc << byteBits) ^ tbl[byte(crc>>byteBits)^b]
	}
	return crc
}
