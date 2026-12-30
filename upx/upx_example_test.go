package upx_test

import (
	"fmt"
	"log"
	"os"

	"github.com/bengarrett/library/upx"
)

func Example() {
	data, err := os.ReadFile("testdata/D2_NRV2B.COM")
	if err != nil {
		log.Fatal(err)
	}
	out, err := upx.Decompress(data)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d bytes packed, %d bytes unpacked\n", len(data), len(out))
	// Output: 547 bytes packed, 4176 bytes unpacked
}
