package imd_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/disk/imd"
)

func Example() {
	img, err := imd.Open("testdata/TEST.IMD")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("version=%s created=%s bytes=%d\n",
		img.Header.Version,
		img.Header.Created.Format("2006-01-02"),
		len(img.Data))
	// Output: version=1.17 created=2011-12-22 bytes=256256
}
