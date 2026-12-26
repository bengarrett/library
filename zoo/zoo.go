// Package zoo reads and decompresses ZOO archives.
//
// The ZOO format was first introduced by Rahul Dhesi around 1986.
// While uncommon on the PC, the format was popular both on the
// Commodore Amiga and UNIX systems. It had a permissive software license,
// but was incompatible with the more ideological GNU licenses
// used in Linux.
//
// The [final release], v2.10 from 1991, was released as public domain software.
//
// Supported compression methods:
//   - Method 0: Stored uncompressed
//   - Method 1: LZW
//   - Method 2: LZH Huffman + LZSS,
//     adapted from Haruhiko Okumura's public domain AR002
//
// Format references include Rahul Dhesi's public domain ZOO 2.10 source
// and Martin Schoenert's public domain [unzoo] (1993).
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [final release]: https://github.com/jduerstock/zoo
// [unzoo]: https://archive.dimacs.rutgers.edu/pub/gap/unzoo.c
package zoo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/bengarrett/library/crc16"
	"github.com/bengarrett/library/dostime"
	"github.com/bengarrett/library/lha"
)

var (
	ErrFormat  = errors.New("zoo: invalid archive")
	ErrCRC     = errors.New("zoo: crc-16 mismatch")
	ErrMethod  = errors.New("zoo: unsupported compression method")
	ErrCorrupt = errors.New("zoo: corrupt compressed data")
)

type Method byte

const (
	MethodStored Method = 0 // Uncompressed
	MethodLZW    Method = 1 // Generic LZW implementation
	MethodLZH    Method = 2 // LZ77+Huffman that is identical to the LHA "lha5" method
)

const (
	magic        = 0xFDC4A7DC // archive and directory entry magic tag
	headerLen    = 34         // base archive header length in bytes
	extHeaderLen = 42         // full ZOO 2.0+ header length in bytes
	extTailLen   = 8          // bytes 34..41: type, comment offset, comment length, version data
	dirLen       = 51         // base directory entry length in bytes
	dirType2     = 2          // type 2 directory entry marker
	dir2Len      = 56         // type 2 directory entry length in bytes
	nameOff      = 38         // short filename offset within a directory entry
	nameLen      = 13         // short filename field length in bytes

	format = "zoo %s: %w"
)

// Header represents a file header inside a ZOO archive.
type Header struct {
	Name           string    // File name or path inside the archive
	Method         Method    // Compression method
	CompressedSize uint32    // Size of the compressed data in bytes
	Size           uint32    // Size of the uncompressed data in bytes
	Modified       time.Time // Last modification time
	CRC            uint16    // CRC-16 checksum of the uncompressed data
	Comment        string    // Per-file comment, if present
}

// File represents a file entry within a ZOO archive.
type File struct {
	Header

	offset int64
	r      io.ReaderAt
}

// Open returns a ReadCloser that provides access to the uncompressed file contents.
func (f *File) Open() (io.ReadCloser, error) {
	sr := io.NewSectionReader(f.r, f.offset, int64(f.CompressedSize))
	b, err := decompress(sr, f.Method, int(f.Size))
	if err != nil {
		return nil, fmt.Errorf(format, "open "+f.Name, err)
	}

	if calc := CRC16(b); calc != f.CRC {
		return nil, fmt.Errorf("expected 0x%04X, got 0x%04X: %w", f.CRC, calc, ErrCRC)
	}

	return io.NopCloser(bytes.NewReader(b)), nil
}

// Reader provides read access to the entries of a ZOO archive.
type Reader struct {
	File    []*File // Non-deleted file entries in the archive
	Comment string  // Archive comment from ZOO 2.0+ headers, if present
}

// NewReader returns a new Reader reading from r, which must have the given size.
func NewReader(r io.ReaderAt, size int64) (*Reader, error) {
	if size < headerLen {
		return nil, ErrFormat
	}

	var header [headerLen]byte
	_, err := r.ReadAt(header[:], 0)
	if err != nil {
		return nil, fmt.Errorf(format, "read header", err)
	}

	if binary.LittleEndian.Uint32(header[20:24]) != magic {
		return nil, ErrFormat
	}
	zooStart := binary.LittleEndian.Uint32(header[24:28])
	zooMinus := binary.LittleEndian.Uint32(header[28:32])
	if zooStart < headerLen || zooStart+zooMinus != 0 || int64(zooStart) > size {
		return nil, ErrFormat
	}

	comment, err := readArchiveComment(r, int64(zooStart), size)
	if err != nil {
		return nil, err
	}

	var files []*File
	offset := int64(zooStart)
	for offset > 0 && offset < size {
		file, next, err := dirEntry(r, offset, size)
		if err != nil {
			return nil, err
		}
		if next == 0 {
			break
		}
		if file != nil {
			files = append(files, file)
		}
		if next <= offset {
			return nil, ErrFormat
		}
		offset = next
	}

	if len(files) == 0 {
		return nil, ErrFormat
	}

	return &Reader{File: files, Comment: comment}, nil
}

// ReadComment reads the archive comment from a ZOO 2.0+ header in r without scanning file entries.
func ReadComment(r io.ReadSeeker) (string, error) {
	var header [headerLen]byte
	_, err := io.ReadFull(r, header[:])
	if err != nil {
		return "", ErrFormat
	}
	if binary.LittleEndian.Uint32(header[20:24]) != magic {
		return "", ErrFormat
	}
	zooStart := binary.LittleEndian.Uint32(header[24:28])
	zooMinus := binary.LittleEndian.Uint32(header[28:32])
	if zooStart < headerLen || zooStart+zooMinus != 0 {
		return "", ErrFormat
	}

	if zooStart < extHeaderLen {
		return "", nil
	}

	var ext [extTailLen]byte
	_, err = io.ReadFull(r, ext[:])
	if err != nil {
		return "", ErrFormat
	}
	cmtPos := binary.LittleEndian.Uint32(ext[1:5])
	cmtLen := binary.LittleEndian.Uint16(ext[5:7])
	if cmtPos == 0 || cmtLen == 0 {
		return "", nil
	}

	size, err := r.Seek(0, io.SeekEnd)
	if err != nil {
		return "", fmt.Errorf(format, "seek end", err)
	}
	if int64(cmtPos)+int64(cmtLen) > size {
		return "", ErrFormat
	}

	_, err = r.Seek(int64(cmtPos), io.SeekStart)
	if err != nil {
		return "", fmt.Errorf(format, "seek comment", err)
	}
	buf := make([]byte, cmtLen)
	_, err = io.ReadFull(r, buf)
	if err != nil {
		return "", ErrFormat
	}
	return string(buf), nil
}

// dirEntry reads a ZOO directory entry at offset and returns the parsed file,
// the offset of the next entry, and any error. A nil file with a non-zero next
// offset indicates a deleted entry, and a next offset of 0 marks the end of the directory.
func dirEntry(r io.ReaderAt, offset, size int64) (*File, int64, error) {
	if offset+dirLen > size {
		return nil, 0, ErrFormat
	}

	var raw [dir2Len]byte
	length := int64(dirLen)
	if offset+dir2Len <= size {
		length = dir2Len
	}
	_, err := r.ReadAt(raw[:length], offset)
	if err != nil {
		return nil, 0, fmt.Errorf(format, "read entry", err)
	}

	if binary.LittleEndian.Uint32(raw[0:4]) != magic {
		return nil, 0, ErrFormat
	}

	next := int64(binary.LittleEndian.Uint32(raw[6:10]))
	if next == 0 {
		return nil, 0, nil
	}

	// skip deleted entries
	if raw[30] != 0 {
		return nil, next, nil
	}

	name := nullStr(raw[nameOff : nameOff+nameLen])
	if raw[4] == dirType2 && length >= dir2Len {
		varLen := int(binary.LittleEndian.Uint16(raw[51:53]))
		if longName, ok := longname(r, offset+dir2Len, size, varLen); ok {
			name = longName
		}
	}

	dataOff := int64(binary.LittleEndian.Uint32(raw[10:14]))
	compSize := binary.LittleEndian.Uint32(raw[24:28])
	origSize := binary.LittleEndian.Uint32(raw[20:24])
	if dataOff+int64(compSize) > size {
		return nil, 0, fmt.Errorf("zoo entry %s exceeds archive bounds: %w", name, ErrFormat)
	}

	pos := int64(binary.LittleEndian.Uint32(raw[32:36]))
	comment, err := readSpan(r, pos, int64(binary.LittleEndian.Uint16(raw[36:38])), size)
	if err != nil {
		return nil, 0, err
	}

	return &File{
		Name:           name,
		Method:         Method(raw[5]),
		CompressedSize: compSize,
		Size:           origSize,
		Modified:       dostime.Local(binary.LittleEndian.Uint16(raw[14:16]), binary.LittleEndian.Uint16(raw[16:18])),
		CRC:            binary.LittleEndian.Uint16(raw[18:20]),
		Comment:        comment,
		offset:         dataOff,
		r:              r,
	}, next, nil
}

// readArchiveComment reads the optional archive comment from a ZOO 2.0+ header extension.
func readArchiveComment(r io.ReaderAt, zooStart, size int64) (string, error) {
	if zooStart < extHeaderLen {
		return "", nil
	}
	var ext [extTailLen]byte
	_, err := r.ReadAt(ext[:], headerLen)
	if err != nil {
		return "", fmt.Errorf(format, "read header extension", err)
	}
	return readSpan(r,
		int64(binary.LittleEndian.Uint32(ext[1:5])),
		int64(binary.LittleEndian.Uint16(ext[5:7])),
		size,
	)
}

// readSpan reads a comment slice at pos of the given length when both are non-zero.
func readSpan(r io.ReaderAt, pos, length, size int64) (string, error) {
	if pos == 0 || length == 0 {
		return "", nil
	}
	if pos < 0 || pos+length > size {
		return "", ErrFormat
	}
	buf := make([]byte, length)
	_, err := r.ReadAt(buf, pos)
	if err != nil {
		return "", fmt.Errorf(format, "read comment", err)
	}
	return string(buf), nil
}

// longname reads the optional long filename and directory name from a
// type 2 ZOO directory entry using the variable length section.
func longname(r io.ReaderAt, offset, size int64, varLen int) (string, bool) {
	if varLen < 2 || offset+int64(varLen) > size {
		return "", false
	}
	buf := make([]byte, varLen)
	_, err := r.ReadAt(buf, offset)
	if err != nil {
		return "", false
	}

	namLen := int(buf[0])
	dirLen := int(buf[1])
	pos := 2
	var longName, dirName string
	if namLen > 0 && pos+namLen <= len(buf) {
		longName = nullStr(buf[pos : pos+namLen])
		pos += namLen
	}
	if dirLen > 0 && pos+dirLen <= len(buf) {
		dirName = nullStr(buf[pos : pos+dirLen])
	}

	if longName == "" && dirName == "" {
		return "", false
	}
	if dirName != "" {
		return path.Join(strings.ReplaceAll(dirName, "\\", "/"), longName), true
	}

	return longName, true
}

func nullStr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(string(b))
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
	const format = "zoo open reader: %w"
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf(format, err)
	}

	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf(format, err)
	}

	r, err := NewReader(f, st.Size())
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf(format, err)
	}

	return &ReadCloser{
		Reader: *r,
		f:      f,
	}, nil
}

// ExtractAll extracts files to dst. If targets are provided, only matching
// entries are extracted, ignoring case.
func (r *Reader) ExtractAll(dst string, targets ...string) error {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return fmt.Errorf(format, "extract all open root", err)
	}
	defer root.Close()

	targetSet := make(map[string]bool, len(targets))
	for _, t := range targets {
		targetSet[strings.ToLower(filepath.Base(t))] = true
	}

	for _, f := range r.File {
		if len(targetSet) > 0 && !targetSet[strings.ToLower(filepath.Base(f.Name))] {
			continue
		}
		err := extract(root, f)
		if err != nil {
			return err
		}
	}
	return nil
}

// extract writes a single archive entry into root using its base filename
// and restores its modification time when available.
func extract(root *os.Root, f *File) error {
	const format = "zoo extract %s: %w"
	src, err := f.Open()
	if err != nil {
		return fmt.Errorf(format, "open entry "+f.Name, err)
	}
	defer src.Close()

	cleanName := filepath.Base(f.Name)
	const mode = 0o644
	out, err := root.OpenFile(cleanName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf(format, "create "+cleanName, err)
	}

	_, copyErr := io.Copy(out, src)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf(format, "write entry "+f.Name, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf(format, "close entry "+f.Name, closeErr)
	}

	if !f.Modified.IsZero() {
		_ = root.Chtimes(cleanName, f.Modified, f.Modified)
	}
	return nil
}

// decompress reads compressed entry data from r and decodes it using method,
// using size as the expected output size for [MethodLZH].
func decompress(r io.Reader, method Method, size int) ([]byte, error) {
	switch method {
	case MethodStored:
		b, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf(format, "read stored", err)
		}
		return b, nil
	case MethodLZW:
		return decodeLZW(r, size)
	case MethodLZH:
		b, err := lha.DecodeLH5(r, size)
		if err != nil {
			return nil, fmt.Errorf(format, "decode lh5", err)
		}
		return b, nil
	default:
		return nil, fmt.Errorf("zoo method %d: %w", method, ErrMethod)
	}
}

// CRC16 calculates the CRC-16 checksum used by ZOO archives
// using the 0xA001 reversed polynomial.
func CRC16(data []byte) uint16 {
	return crc16.Checksum(data)
}
