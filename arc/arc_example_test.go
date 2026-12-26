package arc_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/arc"
)

func Example() {
	r, err := arc.OpenReader("testdata/ARC601.ARC")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	for _, f := range r.Files {
		fmt.Printf("%s: method %d, %dB (CRC 0x%04X)\n", f.Name, f.Method, f.Size, f.CRC)
	}
	// Output:
	// TESTDAT1.TXT: method 8, 2009B (CRC 0xE60D)
	// TESTDAT2.TXT: method 8, 469B (CRC 0xD0AF)
	// TESTDAT3.TXT: method 8, 81410B (CRC 0xE2C5)
}
