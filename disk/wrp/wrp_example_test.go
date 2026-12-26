package wrp_test

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/disk/wrp"
)

func Example() {
	img, err := wrp.Open("testdata/TEST.WRP")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s (%d bytes)\n", img.Banner, len(img.Data))
	// Output: Warp v1.1 Demo (901120 bytes)
}
