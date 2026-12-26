package bincue_test

import (
	"bytes"
	"fmt"
	"log"
	"os"

	"github.com/bengarrett/library/disk/bincue"
)

func Example() {
	bin, err := bincue.OpenReader("testdata/TEST.BIN")
	if err != nil {
		log.Fatal(err)
	}
	defer bin.Close()

	fmt.Printf("size=%dB\n", bin.Size())
	// Output: size=71680B
}

func ExampleReadCue() {
	data, err := os.ReadFile("testdata/TEST.CUE")
	if err != nil {
		log.Fatal(err)
	}

	sheet, err := bincue.ReadCue(bytes.NewReader(data))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: %d track\n", sheet.Files[0].Name, len(sheet.Files[0].Tracks))
	// Output: TEST.BIN: 1 track
}
