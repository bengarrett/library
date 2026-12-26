package dwc_test

import (
	"fmt"
	"log"
	"path/filepath"

	"github.com/bengarrett/library/dwc"
)

func Example() {
	r, err := dwc.OpenReader(filepath.Join("..", "testdata", "DWC495.DWC"))
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	for _, f := range r.File {
		fmt.Printf("%s: %d bytes\n", f.Name, f.Size)
	}
	// Output:
	// TESTDAT1.TXT: 2009 bytes
	// TESTDAT2.TXT: 469 bytes
	// TESTDAT3.TXT: 81410 bytes
}
