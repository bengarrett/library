package zipcrypto_test

import (
	"archive/zip"
	"compress/flate"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"path/filepath"

	"github.com/bengarrett/library/zip/zipcrypto"
)

func Example() {
	zr, err := zip.OpenReader(filepath.Join("..", "..", "testdata", "example-c.zip"))
	if err != nil {
		log.Fatal(err)
	}
	defer zr.Close()

	for _, f := range zr.File {
		if !zipcrypto.IsEncrypted(f) {
			continue
		}
		dr, err := zipcrypto.OpenRaw(f, "library")
		if err != nil {
			fmt.Println("open:", err)
			return
		}
		fr := flate.NewReader(dr)
		hasher := crc32.NewIEEE()
		size := int64(f.UncompressedSize64) //nolint:gosec
		n, err := io.CopyN(hasher, fr, size)
		fr.Close()
		dr.Close()
		if err != nil {
			fmt.Println("read:", err)
			return
		}
		fmt.Printf("%s: method %d, %dB, crc32 match=%v\n",
			f.Name, f.Method, n, hasher.Sum32() == f.CRC32)
	}
	// Output:
	// TESTDAT2.TXT: method 8, 469B, crc32 match=true
}
