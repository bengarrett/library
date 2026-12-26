package pklite_test

import (
	"fmt"
	"log"
	"os"

	"github.com/bengarrett/library/pklite"
)

func Example() {
	data, err := os.ReadFile("testdata/D2_V115.COM")
	if err != nil {
		log.Fatal(err)
	}
	out, err := pklite.Decompress(data)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d bytes packed, %d bytes unpacked\n", len(data), len(out))
	// Output: 877 bytes packed, 4176 bytes unpacked
}
