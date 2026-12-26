// Package lzx reads and decompresses Amiga LZX archives.
//
// LZX was created by Jonathan Forbes and Tomi Poutanen in 1995 for the
// Commodore Amiga. It supports both uncompressed and compressed files,
// including files grouped together in a single compressed stream.
//
// References:
//   - [unlzx.c] from Aminet misc/unix/unlzx.c.gz
//   - [The LZX Page] by Xav Productions
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [unlzx.c]: http://aminet.net/misc/unix/unlzx.c.gz
// [The LZX Page]: http://xavprods.free.fr/lzx/
package lzx

import (
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrFormat      = errors.New("lzx: invalid archive")
	ErrCRCMismatch = errors.New("lzx: crc-32 mismatch")
	ErrMethod      = errors.New("lzx: unsupported compression method")
	ErrCorrupt     = errors.New("lzx: corrupt compressed data")
)

const (
	MethodStore  byte = 0 // Uncompressed and stored
	MethodNormal byte = 2 // LZX LZ77 + canonical Huffman (64KB window)
)

const (
	maxInitCap = 64 * 1024
	format     = "lzx %s: %w"
)

// Header represents a file header inside an LZX archive.
type Header struct {
	Name             string    // file name inside the archive
	Comment          string    // optional note attached to the file
	Method           byte      // how the file data is stored or compressed
	Flags            byte      // extra archive flags for this entry
	Attributes       byte      // file permission bits from the Amiga
	MachineType      byte      // type of computer that created the entry
	ExtractVersion   byte      // minimum LZX version needed to unpack it
	CompressedSize   uint32    // size of the packed data in bytes
	UncompressedSize uint32    // size of the original file in bytes
	Modified         time.Time // date and time the file was last changed
	CRC              uint32    // checksum used to verify the unpacked file
	IsDir            bool      // true when this entry is a directory
}

// File represents a file entry within an LZX archive.
type File struct {
	Header

	offset int64
	r      io.ReaderAt

	// Merged (solid) stream group metadata.
	groupOffset int64
	groupPacked int64
	groupStart  int64
	groupTotal  int
}

// Open returns a ReadCloser that provides access to the uncompressed file contents.
func (f *File) Open() (io.ReadCloser, error) {
	if f.IsDir || f.UncompressedSize == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	var data []byte
	switch f.Method {
	case MethodStore:
		sr := io.NewSectionReader(f.r, f.offset, int64(f.UncompressedSize))
		var err error
		data, err = io.ReadAll(sr)
		if err != nil {
			return nil, fmt.Errorf(format, "open "+f.Name, err)
		}

	case MethodNormal:
		var err error
		data, err = f.openNormal()
		if err != nil {
			return nil, err
		}

	default:
		return nil, fmt.Errorf("lzx method %d: %w", f.Method, ErrMethod)
	}

	if f.CRC != 0 {
		if calc := crc32.ChecksumIEEE(data); calc != f.CRC {
			return nil, fmt.Errorf("lzx expected 0x%08X, got 0x%08X: %w", f.CRC, calc, ErrCRCMismatch)
		}
	}

	return io.NopCloser(bytes.NewReader(data)), nil
}

// openNormal reads and decompresses a mode 2 file, slicing out its range for merged streams.
func (f *File) openNormal() ([]byte, error) {
	offset, size, total := f.offset, int64(f.CompressedSize), int(f.UncompressedSize)
	if f.groupPacked > 0 {
		offset, size, total = f.groupOffset, f.groupPacked, f.groupTotal
	}

	packed, err := io.ReadAll(io.NewSectionReader(f.r, offset, size))
	if err != nil {
		return nil, fmt.Errorf(format, "read "+f.Name, err)
	}

	all, err := newDecoder(packed).decode(total)
	if err != nil {
		return nil, fmt.Errorf(format, "open "+f.Name, err)
	}

	if f.groupPacked == 0 {
		return all, nil
	}

	start := int(f.groupStart)
	unpacked := int(f.UncompressedSize)
	if start < 0 || unpacked < 0 || start > len(all)-unpacked {
		return nil, fmt.Errorf(format, "open "+f.Name, ErrCorrupt)
	}
	return all[start : start+unpacked], nil
}

// Reader provides read access to the entries of an LZX archive.
type Reader struct {
	File []*File
}

// NewReader returns a new Reader reading from r, which must have the given size.
func NewReader(r io.ReaderAt, size int64) (*Reader, error) {
	offset, err := readSignature(r, size)
	if err != nil {
		return nil, err
	}

	var files []*File
	for offset < size {
		f, nextOffset, done, err := readHeader(r, offset, size)
		if err != nil {
			return nil, err
		}
		if done {
			break
		}
		files = append(files, f)
		offset = nextOffset
	}

	if len(files) == 0 {
		return nil, ErrFormat
	}

	// Link merged solid file groups so each member can locate the shared stream.
	for i := 0; i < len(files); {
		if files[i].Flags&flagMerged == 0 {
			i++
			continue
		}
		j := i
		total := 0
		for j < len(files) {
			files[j].groupStart = int64(total)
			total += int(files[j].UncompressedSize)
			if files[j].Flags&flagMerged == 0 || files[j].CompressedSize > 0 {
				break
			}
			j++
		}
		if j >= len(files) || files[j].CompressedSize == 0 {
			return nil, ErrFormat
		}
		streamOff := files[j].offset
		streamLen := int64(files[j].CompressedSize)
		for k := i; k <= j; k++ {
			files[k].groupOffset = streamOff
			files[k].groupPacked = streamLen
			files[k].groupTotal = total
		}
		i = j + 1
	}

	return &Reader{File: files}, nil
}

// ReadCloser is a Reader that must be closed when no longer needed.
type ReadCloser struct {
	Reader

	f *os.File
}

// Close closes the underlying file.
func (rc *ReadCloser) Close() error {
	err := rc.f.Close()
	if err != nil {
		return fmt.Errorf(format, "close", err)
	}
	return nil
}

// OpenReader opens the named file and returns a ReadCloser.
func OpenReader(name string) (*ReadCloser, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf(format, "open reader", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf(format, "open reader", err)
	}
	r, err := NewReader(f, st.Size())
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf(format, "open reader", err)
	}
	return &ReadCloser{
		Reader: *r,
		f:      f,
	}, nil
}

// ExtractAll extracts files flat to dst, stripping archive paths. If targets
// are provided, only matching entries are extracted, ignoring case.
func (r *Reader) ExtractAll(dst string, targets ...string) error {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return fmt.Errorf(format, "extract all open root", err)
	}
	defer root.Close()

	targetSet := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		targetSet[strings.ToLower(filepath.Base(t))] = struct{}{}
	}

	for _, f := range r.File {
		if f.IsDir {
			continue
		}
		if len(targetSet) > 0 {
			if _, ok := targetSet[strings.ToLower(filepath.Base(f.Name))]; !ok {
				continue
			}
		}
		err := extractEntry(root, f)
		if err != nil {
			return err
		}
	}
	return nil
}

func extractEntry(root *os.Root, f *File) error {
	src, err := f.Open()
	if err != nil {
		return fmt.Errorf(format, "extract open entry "+f.Name, err)
	}
	defer src.Close()

	cleanName := filepath.Base(f.Name)
	const perm = 0o644
	out, err := root.OpenFile(cleanName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf(format, "extract create "+cleanName, err)
	}

	_, copyErr := io.Copy(out, src)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf(format, "extract write "+f.Name, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf(format, "extract close "+f.Name, closeErr)
	}
	if !f.Modified.IsZero() {
		// Best effort: timestamp updates may fail on some filesystems.
		_ = root.Chtimes(cleanName, f.Modified, f.Modified)
	}
	return nil
}
