package crc16_test

import (
	"fmt"

	"github.com/bengarrett/library/crc16"
)

func ExampleChecksum() {
	sum := crc16.Checksum([]byte("hello"))
	fmt.Printf("0x%04X\n", sum)
	// Output: 0x34D2
}

func ExampleChecksumCCITT() {
	sum := crc16.ChecksumCCITT([]byte("hello"))
	fmt.Printf("0x%04X\n", sum)
	// Output: 0xC362
}
