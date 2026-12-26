package crunch_test

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/bengarrett/library/crunch"
)

func Example() {
	raw, err := os.ReadFile("testdata/TESTDAT2.TZT")
	if err != nil {
		log.Fatal(err)
	}

	r, err := crunch.NewReader(bytes.NewReader(raw))
	if err != nil {
		log.Fatal(err)
	}

	data, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: %dB (checksum 0x%04X)\n", r.Name, len(data), r.Checksum)
	// Output: TESTDAT2.TXT: 469B (checksum 0xAF8C)
}
