package cp2_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/disk/cp2"
)

func Example() {
	img, err := cp2.Open("testdata/TEST.CP2")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d bytes (%d cyl, %d head, %d spt)\n",
		len(img.Data), img.Cylinders, img.Heads, img.SectorsPerTrack)
	// Output: 512 bytes (1 cyl, 1 head, 1 spt)
}
