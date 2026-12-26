package squeeze_test

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/bengarrett/library/squeeze"
)

func Example() {
	raw, err := os.ReadFile("testdata/TESTDAT2.TQT")
	if err != nil {
		log.Fatal(err)
	}

	r, err := squeeze.NewReader(bytes.NewReader(raw))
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
