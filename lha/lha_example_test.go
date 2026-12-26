package lha_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/lha"
)

func Example() {
	r, err := lha.OpenReader("testdata/LH5.LZH")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	for _, f := range r.Files {
		fmt.Printf("%s: %s, %dB (CRC 0x%04X)\n", f.Name, f.Compression, f.Size, f.CRC)
	}
	// Output:
	// TESTDAT1.TXT: -lh5-, 2009B (CRC 0xE60D)
	// TESTDAT2.TXT: -lh5-, 469B (CRC 0xD0AF)
	// TESTDAT3.TXT: -lh5-, 81410B (CRC 0xE2C5)
}
