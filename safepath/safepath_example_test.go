package safepath_test

import (
	"fmt"

	"github.com/bengarrett/library/safepath"
)

func ExampleClean() {
	fmt.Println(safepath.Clean(`sub\dir\file.txt`))
	fmt.Printf("%q\n", safepath.Clean(`../../evil.txt`))
	// Output:
	// sub/dir/file.txt
	// ""
}
