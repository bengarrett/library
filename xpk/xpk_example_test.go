package xpk_test

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/bengarrett/library/xpk"
)

func Example() {
	data, err := os.ReadFile("testdata/TEST.XPK")
	if err != nil {
		log.Fatal(err)
	}

	r, err := xpk.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		log.Fatal(err)
	}
	rc, err := r.Open()
	if err != nil {
		log.Fatal(err)
	}
	out, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: %q\n", r.Packer, out)
	// Output: NONE: "hello xpk"
}
