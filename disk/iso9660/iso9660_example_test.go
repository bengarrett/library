package iso9660_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/disk/iso9660"
)

func Example() {
	iso, err := iso9660.OpenReader("testdata/TEST.ISO")
	if err != nil {
		log.Fatal(err)
	}
	defer iso.Close()
	fmt.Printf("Volume: %s (%d files)\n", iso.VolumeID, len(iso.File))
	for _, f := range iso.File {
		fmt.Printf("  %s: %d bytes\n", f.Name, f.Size)
	}
	// Output:
	// Volume: TESTDISC (2 files)
	//   TESTDAT1.TXT: 2009 bytes
	//   TESTDAT2.TXT: 469 bytes
}
