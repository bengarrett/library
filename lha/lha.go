// Package lha provides decompression for LHA and LZH file archives.
// Despite the different names, both LHA and LZH containers are the same format.
// The original was created by Haruyasu Yoshizaki (Yoshi) as LHarc
// in 1988-1989, and was renamed in 1990 to LHA to avoid confusion with
// Thom Henderson's popular ARC compression tool.
//
// Some of the compression algorithms of lha were built on Haruhiko Okumura's
// public domain LZSS, LZHUF and AR002 reference implementations,
// as well as Kazuhiko Miki's LArc.
//
// Supported LHarc compression methods:
//   - lh0: stored / uncompressed
//   - lh1: LHarc 1 adaptive Huffman + LZ77
//   - lh4: Huffman + LZ77
//   - lh5:   "
//   - lh6:   "
//   - lh7:   "
//
// Unsupported methods:
//   - lh2: marked as obsolete
//   - lh3: marked as obsolete
//   - lh8: documented as the same as lh7?
//   - lh9: likely unused
//
// Supported [LArc] compression methods:
//   - lz4: LArc stored and uncompressed
//   - lz5: LArc LZ77/LZSS using a 4k window
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// References:
//   - [lhasa] by Simon Howard
//   - [LZH specification]
//   - [LHA file format] overview on Wikipedia
//
// [LArc]: https://fileformats.archiveteam.org/wiki/LArc
// [lhasa]: https://fragglet.github.io/lhasa/
// [LZH specification]: https://formats.kaitai.io/lzh/
// [LHA file format]: https://en.wikipedia.org/wiki/LHA_(file_format)
package lha

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bengarrett/library/crc16"
)

var (
	ErrCorrupt = errors.New("lha: corrupt compressed data")
	ErrCRC     = errors.New("lha: crc-16 mismatch")
	ErrFormat  = errors.New("lha: invalid archive")
	ErrMethod  = errors.New("lha: unsupported compression method")
)

// Method identifies an LHA or LArc compression method.
type Method string

// HostOS identifies the operating system that created an LHA archive entry.
type HostOS byte

const (
	Generic  HostOS = 0   // generic or unspecified (including level 0 headers)
	DOS      HostOS = 'M' // MS-DOS
	OS2      HostOS = '2' // OS/2
	OS9      HostOS = '9' // OS-9
	OS68K    HostOS = 'K' // OS/68K
	OS386    HostOS = '3' // OS/386
	Human68k HostOS = 'H' // Human68k
	UNIX     HostOS = 'U' // UNIX
	CPM      HostOS = 'C' // CP/M
	FLEX     HostOS = 'F' // FLEX
	Mac      HostOS = 'm' // Macintosh
	Runser   HostOS = 'R' // Runser
	TownsOS  HostOS = 'T' // TownsOS
	XOSK     HostOS = 'X' // XOSK
	Amiga    HostOS = 'A' // Amiga
	Win95    HostOS = 'w' // Windows 95/98
	WinNT    HostOS = 'W' // Windows NT
	Atari    HostOS = 'a' // Atari
	Java     HostOS = 'J' // Java
)

// String returns the name of the host operating system, or an empty string for Generic.
func (o HostOS) String() string {
	if o == Generic || o == ' ' {
		return ""
	}
	names := map[HostOS]string{
		DOS:      "MS-DOS",
		OS2:      "OS/2",
		OS9:      "OS-9",
		OS68K:    "OS/68K",
		OS386:    "OS/386",
		Human68k: "Human68k",
		UNIX:     "UNIX",
		CPM:      "CP/M",
		FLEX:     "FLEX",
		Mac:      "Mac",
		Runser:   "Runser",
		TownsOS:  "TownsOS",
		XOSK:     "XOSK",
		Amiga:    "Amiga",
		Win95:    "Windows 95",
		WinNT:    "Windows NT",
		Atari:    "Atari",
		Java:     "Java",
	}
	if name, ok := names[o]; ok {
		return name
	}
	return fmt.Sprintf("unknown(%d)", o)
}

const (
	LH0 Method = "-lh0-" // Uncompressed and stored
	LH1 Method = "-lh1-" // LHarc 1.x adaptive Huffman + LZSS, 4KB window
	LH4 Method = "-lh4-" // Static Huffman + LZSS, 4KB window
	LH5 Method = "-lh5-" // Static Huffman + LZSS, 8KB window
	LH6 Method = "-lh6-" // Static Huffman + LZSS, 32KB window
	LH7 Method = "-lh7-" // Static Huffman + LZSS, 64KB window
	LZ4 Method = "-lz4-" // LArc uncompressed, stored
	LZ5 Method = "-lz5-" // LArc LZSS, 4KB window
	LHD Method = "-lhd-" // Directory entry
)

const (
	preCap = 64 * 1024 // Cap initial output slice pre-allocation

	format = "lha %s: %w"
)

// Header represents a file header inside an archive.
type Header struct {
	Name           string    // entry filename or path
	Method         Method    // compression method identifier, such as "-lh5-"
	CompressedSize uint32    // size of compressed data in bytes
	Size           uint32    // size of original data in bytes
	Modified       time.Time // last modification timestamp
	CRC            uint16    // CRC-16 checksum of the uncompressed data
	Level          byte      // header format level, 0, 1, 2, or 3
	HostOS         HostOS    // host OS ID byte (level 1-3 headers; Generic for level 0)
	IsDir          bool      // true if the entry is a directory
	Comment        string    // comment text from extended header, if present
}

// File represents a file entry within an archive.
type File struct {
	Header

	offset int64
	r      io.ReaderAt
}

// Open returns a ReadCloser that provides access to the uncompressed file contents.
func (f *File) Open() (io.ReadCloser, error) {
	if f.IsDir || f.Method == LHD {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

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

// Reader provides read access to the entries of an archive.
type Reader struct {
	File    []*File
	Comment string // first comment found in the archive, if any
	HostOS  HostOS // first non-Generic host OS ID found in the archive, if any
}

// NewReader returns a new Reader reading from r, which must have the given size.
func NewReader(r io.ReaderAt, size int64) (*Reader, error) {
	var files []*File
	var comment string
	var hostOS HostOS
	var offset int64

	for offset < size {
		file, nextOffset, done, err := readHeader(r, offset, size)
		if err != nil {
			return nil, err
		}
		if done {
			break
		}
		if comment == "" && file.Comment != "" {
			comment = file.Comment
		}
		if hostOS == Generic && file.HostOS != Generic {
			hostOS = file.HostOS
		}
		files = append(files, file)
		offset = nextOffset
	}

	if len(files) == 0 {
		return nil, ErrFormat
	}

	return &Reader{File: files, Comment: comment, HostOS: hostOS}, nil
}

// ReadComment reads the first archive comment from r without decompressing any files.
func ReadComment(r io.ReadSeeker) (string, error) {
	size, err := r.Seek(0, io.SeekEnd)
	if err != nil {
		return "", fmt.Errorf(format, "seek end", err)
	}
	_, err = r.Seek(0, io.SeekStart)
	if err != nil {
		return "", fmt.Errorf(format, "seek start", err)
	}

	reader, err := NewReader(seekReaderAt{r: r}, size)
	if err != nil {
		return "", err
	}
	return reader.Comment, nil
}

type seekReaderAt struct {
	r io.ReadSeeker
}

func (s seekReaderAt) ReadAt(p []byte, off int64) (int, error) {
	_, err := s.r.Seek(off, io.SeekStart)
	if err != nil {
		return 0, fmt.Errorf(format, "seek", err)
	}
	n, err := s.r.Read(p)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return n, io.EOF
		}
		return n, fmt.Errorf(format, "read", err)
	}
	return n, nil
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
	const format = "lha open reader: %w"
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
		return fmt.Errorf(format, "extract all", err)
	}
	defer root.Close()

	target := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		target[strings.ToLower(filepath.Base(t))] = struct{}{}
	}

	for _, f := range r.File {
		if f.IsDir || f.Method == LHD {
			continue
		}
		if len(target) > 0 {
			if _, ok := target[strings.ToLower(filepath.Base(f.Name))]; !ok {
				continue
			}
		}

		err := extract(root, f)
		if err != nil {
			return err
		}
	}
	return nil
}

// extract writes a single archive entry into root using its base filename
// and restores its modification time if present.
func extract(root *os.Root, f *File) error {
	src, err := f.Open()
	if err != nil {
		return fmt.Errorf(format, "extract open "+f.Name, err)
	}
	defer src.Close()

	name := filepath.Base(f.Name)
	const perm = 0o644
	dst, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf(format, "extract create "+name, err)
	}

	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil {
		return fmt.Errorf(format, "extract write "+f.Name, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf(format, "extract close "+f.Name, closeErr)
	}

	if !f.Modified.IsZero() {
		_ = root.Chtimes(name, f.Modified, f.Modified)
	}
	return nil
}

// DecodeLH5 decompresses a raw LHA "-lh5-" stream.
func DecodeLH5(r io.Reader, size int) ([]byte, error) {
	// This is exported so other formats that embed the stream,
	// such as ZOO's Method 2 can reuse this decoder directly.
	return static(r, size, lh5Bits)
}

// decompress decodes an entry stream using the given LHA or LArc method.
func decompress(r io.Reader, method Method, size int) ([]byte, error) {
	switch method {
	case LH0, LZ4:
		b, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf(format, "read stored", err)
		}
		return b, nil
	case LH1:
		return decodeLH1(r, size)
	case LH4:
		return static(r, size, lh4Bits)
	case LH5:
		return static(r, size, lh5Bits)
	case LH6:
		return static(r, size, lh6Bits)
	case LH7:
		return static(r, size, lh7Bits)
	case LZ5:
		return decodeLZ5(r, size)
	case LHD:
		return nil, nil
	default:
		return nil, fmt.Errorf("method %q: %w", method, ErrMethod)
	}
}

// CRC16 returns the 16-bit CRC checksum.
func CRC16(data []byte) uint16 {
	return crc16.Checksum(data)
}
