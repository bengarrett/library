package fat_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/disk/fat"
)

func Example() {
	r, err := fat.OpenReader("testdata/TESTFLOPPY.IMG")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()
	fmt.Printf("Volume: %s (FAT%d, %d files)\n", r.VolumeID, r.Type, len(r.File))
	for _, f := range r.File {
		fmt.Printf("  %s: %d bytes\n", f.Name, f.Size)
	}
	// Output:
	// Volume: TESTFLOPPY (FAT12, 2 files)
	//   HELLO.TXT: 600 bytes
	//   SUB/NESTED.TXT: 11 bytes
}
