// Package iso9660 provides read-only access to ISO 9660 optical disc images
// with support for Joliet long filenames.
//
// It accepts any io.ReaderAt of 2048-byte logical sectors, so it can read
// plain ISO files directly or compose with package [disk/bincue] to read raw
// BIN disc images.
//
// Format references include the ECMA-119 (ISO 9660) specification and the
// Microsoft Joliet specification.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
package iso9660

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/bengarrett/library/safepath"
)

var ErrFormat = errors.New("iso9660: invalid image")

const (
	// Volume descriptors.
	sectorSize     = 2048    // logical sector size in bytes
	firstSector    = 16      // sector index of the first volume descriptor
	primaryType    = 1       // primary volume descriptor type
	suppType       = 2       // supplementary volume descriptor type
	terminatorType = 255     // volume descriptor set terminator
	magic          = "CD001" // standard identifier string
	magicStart     = 1       // start offset of identifier
	magicEnd       = 6       // end offset of identifier
	volIDStart     = 40      // start offset of volume identifier
	volIDEnd       = 72      // end offset of volume identifier
	sysIDStart     = 8       // start offset of system identifier
	sysIDEnd       = 40      // end offset of system identifier
	volSetStart    = 190     // start offset of volume set identifier
	volSetEnd      = 318     // end offset of volume set identifier
	pubStart       = 318     // start offset of publisher identifier
	pubEnd         = 446     // end offset of publisher identifier
	prepStart      = 446     // start offset of data preparer identifier
	prepEnd        = 574     // end offset of data preparer identifier
	appStart       = 574     // start offset of application identifier
	appEnd         = 702     // end offset of application identifier
	createdStart   = 813     // volume creation date and time (17 bytes)
	modifiedStart  = 830     // volume modification date and time (17 bytes)
	expiresStart   = 847     // volume expiration date and time (17 bytes)
	effectiveStart = 864     // volume effective date and time (17 bytes)
	pvdDateLen     = 17      // byte length of a PVD timestamp
	escapeStart    = 88      // start offset of Joliet escape sequence
	escapeEnd      = 91      // end offset of Joliet escape sequence
	rootRecStart   = 156     // offset of root directory record

	// Directory records.
	minRecLen = 34       // minimum directory record length in bytes
	dirFlag   = 0x02     // file flag marking a directory entry
	maxDepth  = 64       // maximum directory recursion depth
	maxSize   = 16 << 20 // maximum directory buffer size in bytes

	// Time and encoding.
	baseYear   = 1900 // epoch year for directory record timestamps
	tzMinutes  = 15   // timezone offset unit in minutes
	secPerMin  = 60   // seconds in a minute
	utf16Bytes = 2    // bytes per UTF-16 code unit
	signBit    = 128  // sign bit threshold for signed byte values
	byteMod    = 256  // wraparound modulus for signed byte values

	format = "iso9660 %s: %w" // error wrapping format
)

// Header describes a file or directory entry in an ISO 9660 image.
type Header struct {
	Name     string    // file or directory path within the image
	Size     uint32    // uncompressed file size in bytes
	Modified time.Time // recording timestamp in UTC
	IsDir    bool      // true when the entry is a directory
}

// File represents a file entry inside an ISO 9660 image.
type File struct {
	Header

	offset int64
	r      io.ReaderAt
}

// Open returns a ReadCloser that provides access to the uncompressed file contents.
func (f *File) Open() (io.ReadCloser, error) {
	sr := io.NewSectionReader(f.r, f.offset, int64(f.Size))
	return io.NopCloser(sr), nil
}

// Reader provides read access to the files in an ISO 9660 image.
type Reader struct {
	File        []*File   // files discovered in the image
	Volume      string    // volume identifier from the descriptor
	SystemID    string    // system identifier from the primary descriptor
	VolumeSet   string    // volume set identifier
	Publisher   string    // publisher identifier
	Preparer    string    // data preparer identifier
	Application string    // application identifier
	Created     time.Time // volume creation timestamp in UTC, zero if unset
	Modified    time.Time // volume modification timestamp in UTC, zero if unset
	Expires     time.Time // volume expiration timestamp in UTC, zero if unset
	Effective   time.Time // volume effective timestamp in UTC, zero if unset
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
	if size < (firstSector+1)*sectorSize {
		return nil, ErrFormat
	}

	desc, err := descriptors(r, size)
	if err != nil {
		return nil, err
	}

	w := &walker{
		r:       r,
		size:    size,
		joliet:  desc.joliet,
		visited: make(map[uint32]bool),
		files:   nil,
	}
	err = w.walk("", desc.lba, desc.size, 0)
	if err != nil {
		return nil, err
	}

	return &Reader{
		File:        w.files,
		Volume:      desc.id,
		SystemID:    desc.systemID,
		VolumeSet:   desc.volumeSet,
		Publisher:   desc.publisher,
		Preparer:    desc.preparer,
		Application: desc.application,
		Created:     desc.created,
		Modified:    desc.modified,
		Expires:     desc.expires,
		Effective:   desc.effective,
	}, nil
}

type descriptor struct {
	lba         uint32    // logical block address of the root directory
	size        uint32    // byte length of the root directory
	id          string    // volume identifier string
	systemID    string    // system identifier string
	volumeSet   string    // volume set identifier string
	publisher   string    // publisher identifier string
	preparer    string    // data preparer identifier string
	application string    // application identifier string
	created     time.Time // volume creation timestamp
	modified    time.Time // volume modification timestamp
	expires     time.Time // volume expiration timestamp
	effective   time.Time // volume effective timestamp
	joliet      bool      // true when Joliet UTF-16BE filenames are used
}

// descriptors reads volume descriptors starting at firstSector and returns the root directory info.
func descriptors(r io.ReaderAt, size int64) (descriptor, error) {
	var (
		hasPrimary bool
		desc       descriptor
		buf        [sectorSize]byte
	)

	for sec := int64(firstSector); (sec+1)*sectorSize <= size; sec++ {
		_, err := r.ReadAt(buf[:], sec*sectorSize)
		if err != nil {
			return descriptor{}, fmt.Errorf(format, "read descriptor", err)
		}
		if string(buf[magicStart:magicEnd]) != magic {
			break
		}

		switch buf[0] {
		case primaryType:
			if !hasPrimary {
				hasPrimary = true
				desc.lba = binary.LittleEndian.Uint32(buf[rootRecStart+2 : rootRecStart+6])
				desc.size = binary.LittleEndian.Uint32(buf[rootRecStart+10 : rootRecStart+14])
				desc.id = trimID(string(buf[volIDStart:volIDEnd]))
				readPVDMeta(&desc, &buf)
			}
		case suppType:
			if jolietEscape(buf[escapeStart:escapeEnd]) {
				desc.joliet = true
				desc.lba = binary.LittleEndian.Uint32(buf[rootRecStart+2 : rootRecStart+6])
				desc.size = binary.LittleEndian.Uint32(buf[rootRecStart+10 : rootRecStart+14])
				if svdID := trimID(decodeUTF16BE(buf[volIDStart:volIDEnd])); svdID != "" {
					desc.id = svdID
				}
			}
		case terminatorType:
			if !hasPrimary {
				return descriptor{}, ErrFormat
			}
			return desc, nil
		}
	}

	if !hasPrimary {
		return descriptor{}, ErrFormat
	}
	return desc, nil
}

// readPVDMeta populates optional descriptive fields and timestamps from a primary descriptor.
func readPVDMeta(desc *descriptor, buf *[sectorSize]byte) {
	desc.systemID = trimID(string(buf[sysIDStart:sysIDEnd]))
	desc.volumeSet = trimID(string(buf[volSetStart:volSetEnd]))
	desc.publisher = trimID(string(buf[pubStart:pubEnd]))
	desc.preparer = trimID(string(buf[prepStart:prepEnd]))
	desc.application = trimID(string(buf[appStart:appEnd]))
	desc.created = pvdDate(buf[createdStart : createdStart+pvdDateLen])
	desc.modified = pvdDate(buf[modifiedStart : modifiedStart+pvdDateLen])
	desc.expires = pvdDate(buf[expiresStart : expiresStart+pvdDateLen])
	desc.effective = pvdDate(buf[effectiveStart : effectiveStart+pvdDateLen])
}

// pvdDate parses a 17-byte ECMA-119 volume timestamp (YYYYMMDDHHMMSScc + tz byte) in UTC.
func pvdDate(b []byte) time.Time {
	if len(b) < pvdDateLen {
		return time.Time{}
	}
	const digitsLen = 16
	s := string(b[:digitsLen])
	if s == "0000000000000000" || strings.Trim(s, "\x00 ") == "" {
		return time.Time{}
	}
	const (
		layout    = "20060102150405"
		centiToNS = 10_000_000
	)
	base, err := time.Parse(layout, s[:len(layout)])
	if err != nil {
		return time.Time{}
	}
	centi, err := strconv.Atoi(s[len(layout):digitsLen])
	if err != nil {
		return time.Time{}
	}
	tz := int(b[digitsLen])
	if tz >= signBit {
		tz -= byteMod
	}
	loc := time.FixedZone("", tz*tzMinutes*secPerMin)
	return time.Date(
		base.Year(), base.Month(), base.Day(),
		base.Hour(), base.Minute(), base.Second(),
		centi*centiToNS, loc,
	).UTC()
}

// trimID strips leading and trailing spaces and null bytes from a volume identifier.
func trimID(s string) string {
	return strings.Trim(s, " \x00")
}

// jolietEscape reports whether esc matches a Joliet UTF-16BE escape sequence.
func jolietEscape(esc []byte) bool {
	if len(esc) < 3 || esc[0] != '%' || esc[1] != '/' {
		return false
	}
	return esc[2] == '@' || esc[2] == 'C' || esc[2] == 'E'
}

type walker struct {
	r       io.ReaderAt     // underlying ISO 9660 image reader
	size    int64           // total image size in bytes
	joliet  bool            // true when Joliet UTF-16BE filenames are used
	visited map[uint32]bool // directory LBAs already walked
	files   []*File         // collected file entries
}

// walk reads a directory extent at lba and collects all file entries recursively.
func (w *walker) walk(prefix string, lba, dirSize uint32, depth int) error {
	if depth > maxDepth || w.visited[lba] {
		return nil
	}
	w.visited[lba] = true

	off := int64(lba) * sectorSize
	if dirSize > maxSize || off < 0 || off+int64(dirSize) > w.size {
		return ErrFormat
	}

	buf := make([]byte, dirSize)
	_, err := w.r.ReadAt(buf, off)
	if err != nil {
		return fmt.Errorf(format, "read directory", err)
	}

	pos := 0
	for pos < len(buf) {
		recLen := int(buf[pos])
		if recLen == 0 {
			pos = ((pos / sectorSize) + 1) * sectorSize
			continue
		}
		if recLen < minRecLen || pos+recLen > len(buf) {
			return ErrFormat
		}
		err = w.record(buf[pos:pos+recLen], prefix, depth)
		if err != nil {
			return err
		}
		pos += recLen
	}
	return nil
}

// record parses a single directory record and either recurses into a subdirectory or appends a file.
func (w *walker) record(rec []byte, prefix string, depth int) error {
	nameLen := int(rec[32])
	if 33+nameLen > len(rec) {
		return ErrFormat
	}

	raw := rec[33 : 33+nameLen]
	// Skip "." (0x00) and ".." (0x01) self/parent directory entries.
	if nameLen == 1 && (raw[0] == 0x00 || raw[0] == 0x01) {
		return nil
	}

	name := decodeName(raw, w.joliet)
	if prefix != "" {
		name = prefix + "/" + name
	}

	lba := binary.LittleEndian.Uint32(rec[2:6])    // extent location
	size := binary.LittleEndian.Uint32(rec[10:14]) // data length in bytes
	if rec[25]&dirFlag != 0 {
		return w.walk(name, lba, size, depth+1)
	}

	off := int64(lba) * sectorSize
	if off < 0 || off+int64(size) > w.size {
		return ErrFormat
	}

	w.files = append(w.files, &File{
		Name:     name,
		Size:     size,
		Modified: recordDate(rec[18:25]), // recording date and time
		IsDir:    false,
		offset:   off,
		r:        w.r,
	})
	return nil
}

// decodeName decodes a directory record name and strips any ISO 9660 version suffix and trailing dot.
func decodeName(raw []byte, joliet bool) string {
	var s string
	if joliet {
		s = decodeUTF16BE(raw)
	} else {
		s = string(raw)
	}
	if i := strings.IndexByte(s, ';'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(s, ".")
}

// decodeUTF16BE decodes big-endian UTF-16 bytes into a Go string.
func decodeUTF16BE(b []byte) string {
	n := len(b) / utf16Bytes
	u := make([]uint16, n)
	for i := range n {
		u[i] = binary.BigEndian.Uint16(b[i*utf16Bytes : i*utf16Bytes+utf16Bytes])
	}
	return string(utf16.Decode(u))
}

// recordDate parses a 7-byte ISO 9660 directory record timestamp in UTC.
func recordDate(b []byte) time.Time {
	year := baseYear + int(b[0])
	month := time.Month(b[1])
	day := int(b[2])
	hour := int(b[3])
	minute := int(b[4])
	sec := int(b[5])
	tz := int(b[6])
	if tz >= signBit {
		tz -= byteMod
	}
	offset := tz * tzMinutes * secPerMin
	loc := time.FixedZone("", offset)
	return time.Date(year, month, day, hour, minute, sec, 0, loc).UTC()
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
		if len(want) > 0 && !want[f.Name] {
			continue
		}
		rel := safepath.Clean(f.Name)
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

// file writes f into root at name and preserves its modification time when set.
func file(root *os.Root, f *File, name string) error {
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
