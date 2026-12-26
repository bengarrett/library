package td0_test

import (
	"fmt"
	"log"
	"os"

	"github.com/bengarrett/library/disk/td0"
)

func Example() {
	raw, err := os.ReadFile("testdata/TEST.TD0")
	if err != nil {
		log.Fatal(err)
	}

	hdr, err := td0.ReadHeader(raw)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("version=%d sides=%d\n", hdr.Version, hdr.Sides)
	// Output: version=20 sides=2
}
