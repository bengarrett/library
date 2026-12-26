package adf_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/disk/adf"
)

func Example() {
	r, err := adf.OpenReader("testdata/TEST.ADF")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	fmt.Printf("Volume: %s (%d files)\n", r.VolumeName, len(r.File))
	for _, f := range r.File {
		fmt.Printf("  %s: %d bytes\n", f.Name, f.Size)
	}
	// Output:
	// Volume: DEMO (1 files)
	//   HELLO.TXT: 11 bytes
}
