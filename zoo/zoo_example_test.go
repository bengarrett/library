package zoo_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/zoo"
)

func Example() {
	r, err := zoo.OpenReader("testdata/TEST.ZOO")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	for _, f := range r.Files {
		fmt.Printf("%s: method %d, %dB (CRC 0x%04X)\n", f.Name, f.Compression, f.Size, f.CRC)
	}
	// Output:
	// TESTDAT1.TXT: method 0, 2009B (CRC 0xE60D)
	// TESTDAT2.TXT: method 1, 469B (CRC 0xD0AF)
	// TESTDAT3.TXT: method 2, 81410B (CRC 0xE2C5)
}
