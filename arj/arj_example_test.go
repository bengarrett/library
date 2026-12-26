package arj_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/arj"
)

func Example() {
	r, err := arj.OpenReader("testdata/ARJ020B.ARJ")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	for _, f := range r.Files {
		fmt.Printf("%s: method %d, %dB (CRC 0x%08X)\n", f.Name, f.Method, f.Size, f.CRC)
	}
	// Output:
	// TESTDAT1.TXT: method 1, 2009B (CRC 0xC71A6911)
	// TESTDAT2.TXT: method 1, 469B (CRC 0xC8DDC359)
	// TESTDAT3.TXT: method 1, 81410B (CRC 0xC065E9C4)
}
