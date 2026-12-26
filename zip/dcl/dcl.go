// Package dcl registers the ZIP Method 10 (PKWARE DCL Implode) decompression
// method with [archive/zip].
//
// Method 10 stores a raw PKWARE Data Compression Library Implode stream,
// separate from ZIP Method 6 in package [zip/explode]. Decompression is
// delegated to package [github.com/bengarrett/library/dcl].
//
//nolint:gochecknoglobals
package dcl

import (
	"archive/zip"
	"io"
	"sync"

	pkdcl "github.com/bengarrett/library/dcl"
)

// Method is the ZIP compression method ID for PKWARE DCL Implode.
const Method uint16 = 10

var registerOnce sync.Once

// Register registers the PKWARE DCL Implode ([Method]) decompressor globally
// with [archive/zip].
func Register() {
	registerOnce.Do(func() {
		zip.RegisterDecompressor(Method, decomp)
	})
}

func decomp(r io.Reader) io.ReadCloser {
	dr, err := pkdcl.NewReader(r)
	if err != nil {
		return errReadCloser{err: err}
	}
	return dr
}

type errReadCloser struct {
	err error
}

func (e errReadCloser) Read(_ []byte) (int, error) {
	return 0, e.err
}

func (e errReadCloser) Close() error {
	return nil
}
