package szdd_test

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/bengarrett/library/szdd"
)

func Example() {
	raw, err := os.ReadFile("testdata/TEST.TX_")
	if err != nil {
		log.Fatal(err)
	}
	r, err := szdd.NewReader(bytes.NewReader(raw))
	if err != nil {
		log.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s, extension restores to: .TX%c\n", out, r.MissingChar)
	// Output: HELLO, extension restores to: .TXT
}
