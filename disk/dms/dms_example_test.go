package dms_test

import (
	"fmt"
	"io"
	"log"
	"os"

	"github.com/bengarrett/library/disk/dms"
)

func Example() {
	img, err := dms.Open("testdata/defacto2-rle.dms")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d banner(s), %d bytes\n", len(img.Banners), len(img.Banners[0]))
	// Output: 1 banner(s), 455 bytes
}

func ExampleRecoverKey() {
	f, err := os.Open("testdata/encrypted.dms")
	if err != nil {
		log.Fatal(err)
	}

	key, err := dms.RecoverKey(f)
	if err != nil {
		_ = f.Close()
		log.Fatal(err)
	}
	_, err = f.Seek(0, io.SeekStart)
	if err != nil {
		_ = f.Close()
		log.Fatal(err)
	}
	img, err := dms.ReadWithKey(f, key)
	_ = f.Close()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("key=%#04x boot=%q\n", key, img.Data[:4])
	// Output: key=0xf82e boot="DOS\x00"
}
