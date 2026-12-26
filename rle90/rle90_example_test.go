package rle90_test

import (
	"fmt"

	"github.com/bengarrett/library/rle90"
)

func ExampleDecode() {
	out := rle90.Decode([]byte{'A', 0x90, 4, 'B'})
	fmt.Println(string(out))
	// Output: AAAAB
}
