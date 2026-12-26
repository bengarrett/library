// Package dwc reads and decompresses DWC archives.
//
// The DWC format was authored by Dean W. Cooper in 1986 as a shareware tool
// for MS-DOS. In 2009 Dean guest-wrote [an article about DWC] in
// Jason Scott's ASCII blog.
//
// Unlike SEA ARC, LHA, or ARJ, DWC stores its file directory at the end of
// the archive followed by a 27-byte trailer ending in the "DWC" signature.
//
// Supported compression methods:
//   - Method 1: Shrunk, using LZW with 3-bit control
//   - Method 2: Stored, uncompressed
//
// Format references include the [Archive Team DWC] documentation and
// Jason Summers' [Deark] dwc module.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [an article about DWC]: https://ascii.textfiles.com/archives/2398
// [Archive Team DWC]: https://fileformats.archiveteam.org/wiki/DWC
// [Deark]: https://entropymine.com/deark/
package dwc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/bengarrett/library/crc16"
	"github.com/bengarrett/library/safepath"
)

var (
	ErrCorrupt = errors.New("dwc: corrupt compressed data")
	ErrCRC     = errors.New("dwc: crc-16 mismatch")
	ErrFormat  = errors.New("dwc: invalid archive")
	ErrMethod  = errors.New("dwc: unsupported compression method")
)

// Method identifies the compression method used for a DWC entry.
type Method byte

const (
	Shrunk Method = 1 // LZW compression.
	Stored Method = 2 // Uncompressed storage.
)

const (
	magic       = "DWC" // archive trailer signature
	trailerSize = 27    // fixed minimum trailer size in bytes
	entrySize   = 34    // minimum directory entry size in bytes
	fnameLen    = 13    // fixed filename field width in bytes
	methodMask  = 0x0F  // low nibble mask for compression method
	flagsShift  = 4     // bit shift for upper nibble flags

	format = "dwc %s: %w"
)

// Header represents a file header inside a DWC archive.
type Header struct {
	Name           string    // Entry file name.
	Method         Method    // Compression method.
	Flags          byte      // Upper nibble flags from the method byte.
	CompressedSize uint32    // Stored size in bytes.
	Size           uint32    // Expanded size in bytes.
	Modified       time.Time // Modification time in UTC.
	CRC            uint16    // CRC-16 checksum of the stored data.
	Comment        string    // Optional entry comment.
	Path           string    // Optional relative directory path.
}

// File represents a file entry within a DWC archive.
type File struct {
	Header

	offset int64
	r      io.ReaderAt
}

// Open returns a ReadCloser that provides access to the uncompressed file contents.
func (f *File) Open() (io.ReadCloser, error) {
	src := make([]byte, f.CompressedSize)
	_, err := f.r.ReadAt(src, f.offset)
	if err != nil {
		return nil, fmt.Errorf(format, "open "+f.Name, err)
	}

	if calc := CRC16(src); calc != f.CRC {
		return nil, fmt.Errorf("expected 0x%04X, got 0x%04X: %w", f.CRC, calc, ErrCRC)
	}

	var out []byte
	switch f.Method {
	case Stored:
		if f.CompressedSize != f.Size {
			return nil, fmt.Errorf(format, f.Name, ErrCorrupt)
		}
		out = src
	case Shrunk:
		var err error
		out, err = unshrink(src, int(f.Size))
		if err != nil {
			return nil, fmt.Errorf(format, f.Name, err)
		}
	default:
		return nil, fmt.Errorf("method %d: %w", f.Method, ErrMethod)
	}

	return io.NopCloser(bytes.NewReader(out)), nil
}

// Reader provides read access to the contents of a DWC archive.
type Reader struct {
	File     []*File
	Modified time.Time
}

// ReadCloser is a Reader that must be closed when no longer needed.
type ReadCloser struct {
	Reader

	f *os.File
}

// Close closes the underlying file.
func (rc *ReadCloser) Close() error {
	if rc.f == nil {
		return nil
	}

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
		return nil, fmt.Errorf(format, "open "+name, err)
	}

	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf(format, "stat "+name, err)
	}

	r, err := NewReader(f, fi.Size())
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	return &ReadCloser{Reader: *r, f: f}, nil
}

// NewReader returns a new Reader reading from r, which must have the given size.
func NewReader(r io.ReaderAt, size int64) (*Reader, error) {
	if size < trailerSize {
		return nil, ErrFormat
	}

	var trailer [trailerSize]byte
	_, err := r.ReadAt(trailer[:], size-trailerSize)
	if err != nil {
		return nil, fmt.Errorf(format, "read trailer", err)
	}
	if string(trailer[24:27]) != magic {
		return nil, ErrFormat
	}

	trailers := int64(binary.LittleEndian.Uint16(trailer[0:2]))
	length := int64(binary.LittleEndian.Uint16(trailer[2:4]))
	modUnix := binary.LittleEndian.Uint32(trailer[16:20])
	entries := int64(binary.LittleEndian.Uint32(trailer[20:24]))

	if trailers < trailerSize || length < entrySize || entries < 0 {
		return nil, ErrFormat
	}

	dirSize := entries * length
	dirOffset := size - trailers - dirSize
	if dirOffset < 0 || dirSize < 0 {
		return nil, ErrFormat
	}

	dir := make([]byte, dirSize)
	_, err = r.ReadAt(dir, dirOffset)
	if err != nil {
		return nil, fmt.Errorf(format, "read directory", err)
	}

	files := make([]*File, 0, entries)
	for i := range entries {
		entry := dir[i*length : (i+1)*length]
		f, err := directory(r, entry, dirOffset)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}

	return &Reader{
		File:     files,
		Modified: time.Unix(int64(modUnix), 0).UTC(),
	}, nil
}

// directory parses a directory entry and reads its optional comment and path metadata.
func directory(r io.ReaderAt, entry []byte, limit int64) (*File, error) {
	compSize := binary.LittleEndian.Uint32(entry[21:25])
	offset := int64(binary.LittleEndian.Uint32(entry[25:29]))
	if offset < 0 || offset+int64(compSize) > limit {
		return nil, ErrFormat
	}

	flags := entry[29]
	length := int(entry[30])
	meta := offset + int64(compSize)
	comment := readMeta(r, meta, length, limit)
	meta += int64(length)

	return &File{
		Name:           trimNull(entry[0:fnameLen]),
		Method:         Method(flags & methodMask),
		Flags:          flags >> flagsShift,
		CompressedSize: compSize,
		Size:           binary.LittleEndian.Uint32(entry[13:17]),
		Modified:       time.Unix(int64(binary.LittleEndian.Uint32(entry[17:21])), 0).UTC(),
		CRC:            binary.LittleEndian.Uint16(entry[32:34]),
		Comment:        comment,
		Path:           readMeta(r, meta, int(entry[31]), limit),
		offset:         offset,
		r:              r,
	}, nil
}

// readMeta reads a null-terminated metadata string if it fits before limit.
func readMeta(r io.ReaderAt, offset int64, length int, limit int64) string {
	if length <= 0 || offset+int64(length) > limit {
		return ""
	}
	buf := make([]byte, length)
	_, err := r.ReadAt(buf, offset)
	if err != nil {
		return ""
	}
	return trimNull(buf)
}

// trimNull returns the substring of b before the first null byte.
func trimNull(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// ExtractAll extracts files to dst. If targets are provided, only matching
// entries are extracted.
func (r *Reader) ExtractAll(dst string, targets ...string) error {
	const perm = 0o750
	err := os.MkdirAll(dst, perm)
	if err != nil {
		return fmt.Errorf(format, "mkdir "+dst, err)
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return fmt.Errorf(format, "open root "+dst, err)
	}
	defer root.Close()

	want := make(map[string]bool, len(targets))
	for _, t := range targets {
		want[t] = true
	}

	for _, f := range r.File {
		full := f.Name
		if f.Path != "" {
			full = f.Path + "/" + f.Name
		}
		if len(want) > 0 && !want[full] && !want[f.Name] {
			continue
		}
		rel := safepath.Clean(full)
		if rel == "" {
			continue
		}
		if dir := filepath.Dir(rel); dir != "." {
			err = root.MkdirAll(dir, perm)
			if err != nil {
				return fmt.Errorf(format, "mkdir "+dir, err)
			}
		}
		err = file(root, f, rel)
		if err != nil {
			return err
		}
	}
	return nil
}

// file writes a single archive entry into root at name and restores its modification time if set.
func file(root *os.Root, f *File, name string) error {
	if root == nil || f == nil {
		return ErrFormat
	}
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	out, err := root.Create(name)
	if err != nil {
		return fmt.Errorf(format, "create "+name, err)
	}

	_, err = io.Copy(out, rc)
	if err != nil {
		_ = out.Close()
		return fmt.Errorf(format, "write "+name, err)
	}

	err = out.Close()
	if err != nil {
		return fmt.Errorf(format, "close "+name, err)
	}
	if !f.Modified.IsZero() {
		_ = root.Chtimes(name, f.Modified, f.Modified)
	}
	return nil
}

// CRC16 returns the 16-bit CRC checksum of data.
func CRC16(data []byte) uint16 {
	return crc16.Checksum(data)
}
