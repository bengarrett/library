// Package arj reads and decompresses ARJ archives.
//
// ARJ was created by Robert Jung in 1991 as shareware for MS-DOS. He
// also released the [UNARJ] C source as a reference extractor for other tools.
//
// There also was [Open-source ARJ], a GPL-licensed C implementation of the ARJ archiver created by
// Andrew Belov under ARJ Software Russia.
//
// Supported compression methods:
//   - Method 0: Uncompressed
//   - Method 1: Compressed most, using static [Huffman + LZ77]
//   - Method 2: Compressed more, using the same
//   - Method 3: Compressed fast, using the same
//   - Method 4: Fastest, using variable-bit LZ77
//
// Format references include Robert Jung's ARJTECH.DOC specification and
// UNARJ reference extractor.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [Open-source ARJ]: https://arj.sourceforge.net/
// [UNARJ]: https://github.com/tripsin/unarj/
// [Huffman + LZ77]: https://fileformats.archiveteam.org/wiki/LZ77_with_Huffman_coding
//
//nolint:gosmopolitan
package arj

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bengarrett/library/dostime"
)

var (
	ErrCorrupt = errors.New("arj: corrupt compressed data")
	ErrCRC     = errors.New("arj: crc-32 mismatch")
	ErrFormat  = errors.New("arj: invalid archive")
	ErrMethod  = errors.New("arj: unsupported compression method")
)

// Method identifies the compression method used for an archive entry.
type Method byte

// Flag represents bit flags in an ARJ file header.
type Flag byte

// HostOS identifies the operating system that created an ARJ archive or entry.
type HostOS byte

const (
	DOS     HostOS = 0  // MS-DOS
	PRIMOS  HostOS = 1  // PRIMOS
	UNIX    HostOS = 2  // UNIX
	Amiga   HostOS = 3  // Amiga
	Mac     HostOS = 4  // Macintosh
	OS2     HostOS = 5  // OS/2
	AppleGS HostOS = 6  // Apple IIGS
	AtariST HostOS = 7  // Atari ST
	NeXT    HostOS = 8  // NeXT
	VMS     HostOS = 9  // VAX/VMS
	Win95   HostOS = 10 // Windows 95/98
	WinNT   HostOS = 11 // Windows NT/2000
)

// String returns the name of the host operating system.
func (o HostOS) String() string {
	switch o {
	case DOS:
		return "MS-DOS"
	case PRIMOS:
		return "PRIMOS"
	case UNIX:
		return "UNIX"
	case Amiga:
		return "Amiga"
	case Mac:
		return "Mac"
	case OS2:
		return "OS/2"
	case AppleGS:
		return "Apple IIGS"
	case AtariST:
		return "Atari ST"
	case NeXT:
		return "NeXT"
	case VMS:
		return "VAX/VMS"
	case Win95:
		return "Windows 95"
	case WinNT:
		return "Windows NT"
	default:
		return fmt.Sprintf("unknown(%d)", o)
	}
}

const (
	Stored  Method = 0 // uncompressed
	Most    Method = 1 // most compression, static huffman and lzss
	More    Method = 2 // more compression, static huffman and lzss
	Fast    Method = 3 // fast compression, static huffman and lzss
	Fastest Method = 4 // fastest compression, variable-bit lzss

	Garbled Flag = 0x01 // encrypted
	Volume  Flag = 0x04 // file continues in next volume
	ExtFile Flag = 0x08 // file is continued from previous volume
)

const (
	headerID0 = 0x60      // first magic byte
	headerID1 = 0xEA      // second magic byte
	minHeader = 30        // minimum basic header size in bytes
	maxHeader = 2600      // maximum basic header size in bytes
	dirType   = 3         // directory entry file type
	crcLen    = 4         // trailing crc-32 size in bytes
	maxCap    = 64 * 1024 // cap for initial output buffer allocation

	format = "arj %s: %w"
)

// Header represents a file header inside an ARJ archive.
type Header struct {
	Name           string
	Comment        string
	Method         Method
	Flags          Flag
	HostOS         HostOS
	CompressedSize uint32
	Size           uint32
	Modified       time.Time
	CRC            uint32
	IsDir          bool
}

// File represents a file entry within an ARJ archive.
type File struct {
	Header

	offset int64
	r      io.ReaderAt
}

// Open returns a ReadCloser that provides access to the uncompressed file contents.
func (f *File) Open() (io.ReadCloser, error) {
	if f.IsDir {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	sr := io.NewSectionReader(f.r, f.offset, int64(f.CompressedSize))
	data, err := decompress(f.Method, sr, int(f.Size))
	if err != nil {
		return nil, fmt.Errorf(format, "open "+f.Name, err)
	}

	if calc := crc32.ChecksumIEEE(data); calc != f.CRC {
		return nil, fmt.Errorf("expected 0x%08X, got 0x%08X: %w", f.CRC, calc, ErrCRC)
	}

	return io.NopCloser(bytes.NewReader(data)), nil
}

// Reader provides read access to the entries of an ARJ archive.
type Reader struct {
	File    []*File // archive entries
	Comment string  // optional archive comment
	HostOS  HostOS  // host OS recorded in the main archive header
}

// NewReader returns a new Reader reading from r, which must have the given size.
func NewReader(r io.ReaderAt, size int64) (*Reader, error) {
	// Read main archive header at offset 0.
	header, offset, done, err := block(r, 0, size)
	if err != nil || done {
		return nil, ErrFormat
	}
	_, archiveComment := info(header)

	var files []*File
	for offset < size {
		hdr, dataOff, end, err := block(r, offset, size)
		if err != nil {
			return nil, err
		}
		if end {
			break
		}

		file, nextOff, err := file(r, hdr, dataOff, size)
		if err != nil {
			return nil, err
		}
		files = append(files, file)
		offset = nextOff
	}

	if len(files) == 0 {
		return nil, ErrFormat
	}

	return &Reader{
		File:    files,
		Comment: archiveComment,
		HostOS:  HostOS(header[3]),
	}, nil
}

// ReadComment reads the archive comment from the main ARJ header in r without scanning file entries.
func ReadComment(r io.Reader) (string, error) {
	const prefixLen = 4
	var prefix [prefixLen]byte
	_, err := io.ReadFull(r, prefix[:])
	if err != nil {
		return "", ErrFormat
	}
	if prefix[0] != headerID0 || prefix[1] != headerID1 {
		return "", ErrFormat
	}

	basic := int(binary.LittleEndian.Uint16(prefix[2:4]))
	if basic < minHeader || basic > maxHeader {
		return "", ErrFormat
	}

	buf := make([]byte, basic+crcLen)
	_, err = io.ReadFull(r, buf)
	if err != nil {
		return "", ErrFormat
	}
	body := buf[:basic]
	want := binary.LittleEndian.Uint32(buf[basic:])
	if crc32.ChecksumIEEE(body) != want {
		return "", ErrFormat
	}

	_, comment := info(body)
	return comment, nil
}

// block reads one ARJ header block, comprising the magic, basic header, CRC-32, and extended headers.
func block(
	r io.ReaderAt, offset, size int64,
) (body []byte, next int64, done bool, err error) { //nolint:nonamedreturns
	const prefixLen = 4
	if offset+prefixLen > size {
		return nil, offset, false, ErrFormat
	}

	var prefix [prefixLen]byte
	_, err = r.ReadAt(prefix[:], offset)
	if err != nil {
		return nil, offset, false, fmt.Errorf(format, "read header prefix", err)
	}
	if prefix[0] != headerID0 || prefix[1] != headerID1 {
		return nil, offset, false, ErrFormat
	}

	basic := int64(binary.LittleEndian.Uint16(prefix[2:4]))
	if basic == 0 {
		return nil, offset + prefixLen, true, nil
	}
	if basic < minHeader || basic > maxHeader {
		return nil, offset, false, ErrFormat
	}

	if offset+prefixLen+basic+crcLen > size {
		return nil, offset, false, ErrFormat
	}

	buf := make([]byte, basic+crcLen)
	_, err = r.ReadAt(buf, offset+prefixLen)
	if err != nil {
		return nil, offset, false, fmt.Errorf(format, "read header body", err)
	}

	body = buf[:basic]
	want := binary.LittleEndian.Uint32(buf[basic:])
	if crc32.ChecksumIEEE(body) != want {
		return nil, offset, false, ErrFormat
	}

	pos := offset + prefixLen + basic + crcLen
	pos, err = skipExtended(r, pos, size)
	if err != nil {
		return nil, offset, false, err
	}

	return body, pos, false, nil
}

// skipExtended advances past any extended header blocks following a basic header.
func skipExtended(r io.ReaderAt, pos, size int64) (int64, error) {
	const ext = 2
	for {
		if pos+ext > size {
			return pos, ErrFormat
		}

		var raw [ext]byte
		_, err := r.ReadAt(raw[:], pos)
		if err != nil {
			return pos, fmt.Errorf(format, "read ext header", err)
		}

		pos += ext
		length := int64(binary.LittleEndian.Uint16(raw[:]))
		if length == 0 {
			return pos, nil
		}

		if pos+length+crcLen > size {
			return pos, ErrFormat
		}

		pos += length + crcLen
	}
}

// file decodes one basic file header and returns the entry and next offset.
func file(r io.ReaderAt, body []byte, offset, size int64) (*File, int64, error) {
	name, comment := info(body)
	compSize := binary.LittleEndian.Uint32(body[12:16])

	next := offset + int64(compSize)
	if next > size {
		return nil, 0, fmt.Errorf(format, "entry exceeds archive bounds: "+name, ErrFormat)
	}

	return &File{
		Name:           strings.ReplaceAll(name, "\\", "/"),
		Comment:        comment,
		Method:         Method(body[5]),
		Flags:          Flag(body[4]),
		HostOS:         HostOS(body[3]),
		CompressedSize: compSize,
		Size:           binary.LittleEndian.Uint32(body[16:20]),
		Modified: dostime.Local(
			binary.LittleEndian.Uint16(body[10:12]),
			binary.LittleEndian.Uint16(body[8:10]),
		),
		CRC:    binary.LittleEndian.Uint32(body[20:24]),
		IsDir:  body[6] == dirType,
		offset: offset,
		r:      r,
	}, next, nil
}

// info extracts the null-terminated filename and comment from a basic header.
func info(body []byte) (name, comment string) { //nolint:nonamedreturns
	if len(body) == 0 {
		return "", ""
	}
	firstLen := int(body[0])
	if firstLen >= len(body) {
		return "", ""
	}
	rest := body[firstLen:]
	if i := bytes.IndexByte(rest, 0); i >= 0 {
		name = string(rest[:i])
		rest = rest[i+1:]
		if j := bytes.IndexByte(rest, 0); j >= 0 {
			comment = string(rest[:j])
		}
	}
	return name, comment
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

// ExtractAll extracts files to dst. If targets are provided, only matching
// entries are extracted, ignoring case.
func (r *Reader) ExtractAll(dst string, targets ...string) error {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return fmt.Errorf(format, "extract all open root", err)
	}
	defer root.Close()

	target := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		target[strings.ToLower(filepath.Base(t))] = struct{}{}
	}

	for _, f := range r.File {
		if f.IsDir {
			continue
		}
		if len(target) > 0 {
			if _, ok := target[strings.ToLower(filepath.Base(f.Name))]; !ok {
				continue
			}
		}
		err := entry(root, f)
		if err != nil {
			return err
		}
	}
	return nil
}

// entry writes a single archive file entry into root.
func entry(root *os.Root, f *File) error {
	src, err := f.Open()
	if err != nil {
		return fmt.Errorf(format, "entry open "+f.Name, err)
	}
	defer src.Close()

	name := filepath.Base(f.Name)
	const perm = 0o644
	out, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf(format, "entry create "+name, err)
	}

	_, copyErr := io.Copy(out, src)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf(format, "entry write "+f.Name, copyErr)
	}

	if closeErr != nil {
		return fmt.Errorf(format, "entry close "+f.Name, closeErr)
	}

	if !f.Modified.IsZero() {
		_ = root.Chtimes(name, f.Modified, f.Modified)
	}
	return nil
}

// decompress decodes an entry payload using the given ARJ compression method.
func decompress(method Method, r io.Reader, size int) ([]byte, error) {
	switch method {
	case Stored:
		b, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf(format, "read stored", err)
		}
		return b, nil

	case Most, More, Fast:
		return decode(r, size)

	case Fastest:
		return fastest(r, size)

	default:
		return nil, fmt.Errorf("method %d: %w", method, ErrMethod)
	}
}
