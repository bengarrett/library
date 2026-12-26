package pak_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/pak"
)

func Example() {
	r, err := pak.OpenReader("testdata/PAK100.PAK")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	for _, f := range r.Files {
		fmt.Printf("%s: method %d, %dB (CRC 0x%04X)\n", f.Name, f.Method, f.Size, f.CRC)
	}
	// Output:
	// TESTDAT1.TXT: method 10, 2009B (CRC 0xE60D)
	// TESTDAT2.TXT: method 10, 469B (CRC 0xD0AF)
	// TESTDAT3.TXT: method 10, 81410B (CRC 0xE2C5)
}
