// Package adf reads Amiga Disk File images formatted with OFS or FFS.
//
// It supports Amiga Original File System and Fast File System floppy disk
// images. More information can be found in Laurent Clévy's Amiga Disk File
// format [FAQ].
//
// Supported are:
// - Standard Double Density, 880 KiB and 1760 sectors
// - High Density, 1.76 MiB and 3520 sectors
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [FAQ]: http://lclevy.free.fr/adflib/adf_info.html
package adf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/bengarrett/library/dostime"
	"github.com/bengarrett/library/safepath"
)

var (
	ErrCorrupt = errors.New("adf: corrupt filesystem")
	ErrFormat  = errors.New("adf: invalid format")
	ErrNonDOS  = errors.New("adf: no disk os or custom trackloader")
)

const (
	ddBlocks  = 1760 // 880 KiB double density floppy
	hdBlocks  = 3520 // 1.76 MiB high density floppy
	blockSize = 512  // bytes per floppy sector
	ddSize    = ddBlocks * blockSize
	hdSize    = hdBlocks * blockSize

	// Block types.
	typeHeader = 2  // root, directory, or file header block
	typeData   = 8  // file data block
	typeList   = 16 // file extension list block

	// Secondary types.
	secRoot    uint32 = 1          // root block
	secUserDir uint32 = 2          // user directory
	secFile    uint32 = 0xFFFFFFFD // file header, -3 as uint32

	// Offsets within 512-byte header and extension blocks.
	offType     = 0   // primary block type
	offTable    = 24  // directory hash table or file data pointers
	tableSize   = 72  // entries in the hash table
	offSize     = 324 // file size in bytes
	offComment  = 328 // length-prefixed comment string
	offDate     = 420 // last modified timestamp (or root alteration date)
	offName     = 432 // length-prefixed file or volume name
	offDiskDate = 472 // last disk alteration timestamp in the root block
	offCreated  = 484 // filesystem creation timestamp in the root block
	offChain    = 496 // next block in hash collision chain
	offExt      = 504 // next extension list block
	offSecType  = 508 // secondary block type

	// Original File System data block header fields.
	headers     = 24                  // OFS data block header bytes
	maxDataSize = blockSize - headers // max payload bytes per OFS data block
	offDataSize = 12                  // payload byte count in an OFS data block

	maxComments = 79
	maxNames    = 30
	maxChains   = 4096
	perm        = 0o750

	format = "adf %s: %w"
)

// Reader provides read-only access to files inside an Amiga ADF image.
type Reader struct {
	Volume   string    // disk volume label
	FFS      bool      // true for fast file system, false for original
	Modified time.Time // last disk alteration time from the root block, zero if unset
	Created  time.Time // filesystem creation time from the root block, zero if unset
	File     []*File   // files discovered in the image

	r      io.ReaderAt
	blocks uint32
}

// ReadCloser is a Reader that also closes its underlying file.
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

// File represents a single file inside an Amiga ADF image.
type File struct {
	Name     string    // full path inside the disk image
	Size     int64     // uncompressed size in bytes
	Modified time.Time // last modification time
	Comment  string    // optional Amiga file comment

	reader *Reader
	header uint32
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
	if size != ddSize && size != hdSize {
		return nil, ErrFormat
	}

	var boot [blockSize]byte
	_, err := r.ReadAt(boot[:], 0)
	if err != nil {
		return nil, fmt.Errorf(format, "read bootblock", err)
	}
	if boot[0] != 'D' || boot[1] != 'O' || boot[2] != 'S' || boot[3] > 7 {
		return nil, ErrNonDOS
	}

	blocks := uint32(ddBlocks)
	if size == hdSize {
		blocks = hdBlocks
	}
	const rootDiv = 2 // root block sits at the midpoint of the disk
	block := blocks / rootDiv

	rd := &Reader{
		Volume:   "",
		FFS:      boot[3]&1 != 0,
		Modified: time.Time{},
		Created:  time.Time{},
		File:     nil,
		r:        r,
		blocks:   blocks,
	}

	var root [blockSize]byte
	err = rd.read(block, &root)
	if err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(root[offType:]) != typeHeader ||
		binary.BigEndian.Uint32(root[offSecType:]) != secRoot {
		return nil, ErrNonDOS
	}

	rd.Volume = basic(root[offName:], maxNames)
	rd.Modified = amiga(root[offDiskDate:])
	rd.Created = amiga(root[offCreated:])
	visited := map[uint32]bool{block: true}
	err = rd.walkDir(&root, "", visited)
	if err != nil {
		return nil, err
	}
	return rd, nil
}

// ExtractAll extracts files to dst. If targets are provided, only matching
// entries are extracted.
func (r *Reader) ExtractAll(dst string, targets ...string) error {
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
		name := safepath.Clean(f.Name)
		if name == "" {
			continue
		}
		if dir := filepath.Dir(name); dir != "." {
			err = root.MkdirAll(dir, perm)
			if err != nil {
				return fmt.Errorf(format, "mkdir "+dir, err)
			}
		}
		err = extract(root, f, name)
		if err != nil {
			return err
		}
	}
	return nil
}

// read reads a single 512-byte sector at block into dst.
func (r *Reader) read(block uint32, dst *[blockSize]byte) error {
	if block >= r.blocks {
		return ErrCorrupt
	}

	off := int64(block) * blockSize
	_, err := r.r.ReadAt(dst[:], off)
	if err != nil {
		return fmt.Errorf(format, fmt.Sprintf("read block %d", block), err)
	}
	return nil
}

// walkDir iterates over every non-empty slot in a directory block's hash table.
func (r *Reader) walkDir(block *[blockSize]byte, dir string, visited map[uint32]bool) error {
	for i := range tableSize {
		blk := binary.BigEndian.Uint32(block[offTable+i*4:])
		if blk == 0 {
			continue
		}
		err := r.walkChain(blk, dir, visited)
		if err != nil {
			return err
		}
	}
	return nil
}

// walkChain follows a directory hash collision chain starting at start and records files and subdirectories.
func (r *Reader) walkChain(start uint32, dir string, visited map[uint32]bool) error {
	block := start
	for steps := 0; block != 0; steps++ {
		if steps >= maxChains || visited[block] {
			return ErrCorrupt
		}
		visited[block] = true

		var buf [blockSize]byte
		err := r.read(block, &buf)
		if err != nil {
			return err
		}
		if binary.BigEndian.Uint32(buf[offType:]) != typeHeader {
			return ErrCorrupt
		}

		name := basic(buf[offName:], maxNames)
		fullName := name
		if dir != "" {
			fullName = path.Join(dir, name)
		}

		secType := binary.BigEndian.Uint32(buf[offSecType:])
		switch secType {
		case secUserDir:
			err = r.walkDir(&buf, fullName, visited)
			if err != nil {
				return err
			}
		case secFile:
			r.File = append(r.File, &File{
				Name:     fullName,
				Size:     int64(binary.BigEndian.Uint32(buf[offSize:])),
				Modified: amiga(buf[offDate:]),
				Comment:  basic(buf[offComment:], maxComments),
				reader:   r,
				header:   block,
			})
		}

		block = binary.BigEndian.Uint32(buf[offChain:])
	}
	return nil
}

// Open returns a ReadCloser that provides access to the uncompressed file contents.
func (f *File) Open() (io.ReadCloser, error) {
	if f.Size == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	blocks, err := f.collect()
	if err != nil {
		return nil, err
	}

	return &fileReader{
		r:         f.reader,
		blocks:    blocks,
		remaining: f.Size,
		index:     0,
		raw:       [blockSize]byte{},
		buf:       nil,
	}, nil
}

func (f *File) collect() ([]uint32, error) {
	var (
		out      = make([]uint32, 0, min(f.Size/maxDataSize+1, int64(f.reader.blocks)))
		visited  = make(map[uint32]bool)
		block    = f.header
		wantType = uint32(typeHeader)
	)
	for block != 0 {
		if visited[block] {
			return nil, ErrCorrupt
		}
		visited[block] = true

		var header [blockSize]byte
		err := f.reader.read(block, &header)
		if err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint32(header[offType:]) != wantType {
			return nil, ErrCorrupt
		}

		// Data block pointers are stored in reverse order from index 71 down to 0.
		for i := tableSize - 1; i >= 0; i-- {
			dataBlk := binary.BigEndian.Uint32(header[offTable+i*4:])
			if dataBlk == 0 {
				break
			}
			out = append(out, dataBlk)
		}

		block = binary.BigEndian.Uint32(header[offExt:])
		wantType = typeList
	}
	return out, nil
}

type fileReader struct {
	r         *Reader         // parent disk image reader
	blocks    []uint32        // ordered list of data block numbers
	remaining int64           // unread bytes left in the file
	index     int             // next entry in blocks to load
	raw       [blockSize]byte // buffer for the current raw disk sector
	buf       []byte          // unread payload slice within raw
}

// Read implements io.Reader by streaming payload bytes across the file's data blocks.
func (fr *fileReader) Read(p []byte) (int, error) {
	if fr.remaining <= 0 {
		return 0, io.EOF
	}
	if len(fr.buf) == 0 {
		err := fr.next()
		if err != nil {
			return 0, err
		}
	}
	n := copy(p, fr.buf)
	if int64(n) > fr.remaining {
		n = int(fr.remaining)
	}
	fr.buf = fr.buf[n:]
	fr.remaining -= int64(n)
	return n, nil
}

// Close implements io.Closer and is a no-op.
func (fr *fileReader) Close() error {
	return nil
}

// next loads the next data block into fr.raw and points fr.buf at its payload bytes.
func (fr *fileReader) next() error {
	if fr.index >= len(fr.blocks) {
		return ErrCorrupt
	}
	err := fr.r.read(fr.blocks[fr.index], &fr.raw)
	if err != nil {
		return err
	}
	fr.index++

	if fr.r.FFS {
		fr.buf = fr.raw[:]
		return nil
	}

	if binary.BigEndian.Uint32(fr.raw[offType:]) != typeData {
		return ErrCorrupt
	}
	size := binary.BigEndian.Uint32(fr.raw[offDataSize:])
	if size == 0 || size > maxDataSize {
		return ErrCorrupt
	}
	fr.buf = fr.raw[headers : headers+size]
	return nil
}

// extract writes the contents of f to name inside root and preserves its modified time.
func extract(root *os.Root, f *File, name string) error {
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

// basic reads a length-prefixed string from b, capped at maximum bytes.
func basic(b []byte, maximum int) string {
	if len(b) == 0 {
		return ""
	}
	n := min(int(b[0]), maximum, len(b)-1)
	return string(b[1 : 1+n])
}

// amiga reads a 12-byte AmigaDOS date stamp from b.
func amiga(b []byte) time.Time {
	days := binary.BigEndian.Uint32(b[0:4])
	mins := binary.BigEndian.Uint32(b[4:8])
	ticks := binary.BigEndian.Uint32(b[8:12])
	return dostime.Amiga(days, mins, ticks)
}
