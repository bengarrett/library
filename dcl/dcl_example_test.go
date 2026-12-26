package dcl_test

import (
	"bytes"
	"fmt"
	"io"
	"log"

	"github.com/bengarrett/library/dcl"
)

func Example() {
	stream := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	r, err := dcl.NewReader(bytes.NewReader(stream))
	if err != nil {
		log.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(out))
	// Output:
	// AIAIAIAIAIAIA
}
