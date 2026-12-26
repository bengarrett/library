package lbr_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/lbr"
)

func Example() {
	r, err := lbr.OpenReader("testdata/TEST.LBR")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	for _, f := range r.Files {
		fmt.Printf("%s: %dB (CRC 0x%04X)\n", f.Name, f.Size, f.CRC)
	}
	// Output:
	// TESTDAT1.TXT: 2009B (CRC 0xF7D5)
	// TESTDAT2.TXT: 469B (CRC 0xD003)
	// TESTDAT3.TXT: 81410B (CRC 0x617F)
}
