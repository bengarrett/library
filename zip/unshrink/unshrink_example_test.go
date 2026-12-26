package unshrink_test

import (
	"archive/zip"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"path/filepath"

	"github.com/bengarrett/library/zip/unshrink"
)

func Example() {
	// Register the Unshrink decompressor with the archive zip package.
	unshrink.Register()

	rc, err := zip.OpenReader(filepath.Join("..", "..", "testdata", "example-s.zip"))
	if err != nil {
		log.Fatal(err)
	}
	defer rc.Close()

	for n, f := range rc.File {
		fr, _ := f.Open()
		hasher := crc32.NewIEEE()
		size := int64(f.UncompressedSize64) //nolint:gosec
		_, _ = io.CopyN(hasher, fr, size)

		fmt.Printf("%d. Decompressed method %d: %s, %dB\n"+
			"Stored zip crc32 %x, and copied to buffer: %x\n",
			n+1, f.Method, f.Name, f.UncompressedSize64, f.CRC32, hasher.Sum32())

		fr.Close()
	}
	// Output: 1. Decompressed method 1: S.BIN, 2048B
	// Stored zip crc32 8314ddd9, and copied to buffer: 8314ddd9
}
