// Package pak reads and decompresses PAK archives.
//
// The PAK format was authored by Jeffery Porter under NoGate Consulting in
// 1988 to 1990.
//
// The PAK format is fully backwards compatible with the methods used
// by the older ARC format. However, it introduced two new compression
// methods to extend and improve the format, while breaking compatibility
// with the commercial ARC toolset sold by SEA. And so NoGate gave their
// ecosystem a new name, to avoid legal and trademark conflicts.
//
// PAK extends the SEA ARC container format with additional compression methods:
//   - Method 10: Crushed, found in PAK v1 from 1988.
//   - Method 11: Distilled, found in PAK v2 from 1990.
//
// NoGate Consulting never published the Crushed or Distilled compression
// specifications; the format details were reverse-engineered by Dag Agren
// for [XADMaster].
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [XADMaster]: https://github.com/MacPaw/XADMaster/
//
//nolint:gochecknoglobals
package pak

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/bengarrett/library/arc"
)

var ErrCorrupt = errors.New("pak: corrupt compressed data")

// Method identifies a PAK compression method.
type Method byte

const (
	MethodCrushed   Method = 10 // LZW + RLE
	MethodDistilled Method = 11 // LZ77 + Huffman, introduced in PAK v2
)

const format = "pak %s: %w"

// Type aliases matching [github.com/bengarrett/library/arc] so callers can
// work with PAK archives without importing arc directly.
type (
	Header     = arc.Header
	File       = arc.File
	Reader     = arc.Reader
	ReadCloser = arc.ReadCloser
)

var registerOnce sync.Once

// Register registers the PAK decompressors with [github.com/bengarrett/library/arc].
func Register() {
	registerOnce.Do(func() {
		arc.RegisterDecompressor(arc.Method(MethodCrushed), uncrush)
		arc.RegisterDecompressor(arc.Method(MethodDistilled), undistill)
	})
}

// RegisterReader registers the PAK Crushed, method 10, and Distilled, method 11,
// decompressors on a single [arc.Reader] without affecting other ARC readers.
func RegisterReader(r *arc.Reader) {
	r.RegisterDecompressor(arc.Method(MethodCrushed), uncrush)
	r.RegisterDecompressor(arc.Method(MethodDistilled), undistill)
}

// NewReader returns a new Reader reading from r, which must have the given size.
func NewReader(r io.ReaderAt, size int64) (*Reader, error) {
	rd, err := arc.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf(format, "new reader", err)
	}
	RegisterReader(rd)
	return rd, nil
}

// OpenReader opens the named file and returns a ReadCloser.
func OpenReader(name string) (*ReadCloser, error) {
	rc, err := arc.OpenReader(name)
	if err != nil {
		return nil, fmt.Errorf(format, "open reader", err)
	}
	RegisterReader(&rc.Reader)
	return rc, nil
}

// ReadComment scans r for PAK archive comments without decompressing files.
func ReadComment(r io.ReadSeeker) (string, error) {
	comment, err := arc.ReadComment(r)
	if err != nil {
		return "", fmt.Errorf(format, "read comment", err)
	}
	return comment, nil
}
