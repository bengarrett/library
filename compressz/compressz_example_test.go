package compressz_test

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/bengarrett/library/compressz"
)

func Example() {
	raw, err := os.ReadFile("testdata/TESTDAT3.TXT.Z")
	if err != nil {
		log.Fatal(err)
	}

	r, err := compressz.NewReader(bytes.NewReader(raw))
	if err != nil {
		log.Fatal(err)
	}

	out, err := io.ReadAll(r)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%dB (maxBits=%d, blockMode=%v)\n", len(out), r.MaxBits, r.BlockMode)
	// Output: 81410B (maxBits=16, blockMode=true)
}
