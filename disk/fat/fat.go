// Package fat reads FAT12, FAT16, and FAT32 disk images, including IMG and IMA files.
//
// FAT or File Allocation Table is the original PC file system created by Microsoft
// for use with its BASIC programming language, and later purposed into DOS.
//
//   - FAT12 was used on PC/MS-DOS floppy disks.
//   - FAT16 was developed for MS-DOS v3 for use with hard drives.
//   - FAT32 was introduced in Microsoft Windows 95 and permits longer filenames and paths.
//
// Format references include the Microsoft FAT32 File System Specification
// ([fatgen103]) and the OSDev FAT documentation.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [fatgen103]: https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf
package fat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bengarrett/library/safepath"
)

var (
	ErrCorrupt = errors.New("fat: corrupt filesystem")
	ErrFormat  = errors.New("fat: invalid image")
)

// Type identifies the FAT variant of a disk image.
type Type int

const (
	FAT12 Type = 12 // 12-bit format used on MS-DOS floppy disks.
	FAT16 Type = 16 // 16-bit format used on DOS and Windows partitions.
	FAT32 Type = 32 // 32-bit format introduced with Windows 95 OSR2.
)

const (
	// Common FAT geometry and directory constants.
	bootSize   = 512     // size of the boot sector in bytes
	firstClust = 2       // first valid data cluster number
	maxFATRead = 1 << 24 // maximum FAT table size to read in bytes
	entrySize  = 32      // size of one directory entry in bytes
	dirPerm    = 0o750   // directory permission mode for extraction

	// FAT12 constants.
	fat12Max   = 4085   // cluster limit for FAT12
	fat12EOF   = 0x0FF8 // end-of-chain marker for FAT12
	fat12Mask  = 0x0FFF // low 12-bit value mask for even FAT12 entries
	fat12Shift = 4      // shift for odd FAT12 entries

	// FAT16 constants.
	fat16Max  = 65525  // cluster limit for FAT16
	fat16EOF  = 0xFFF8 // end-of-chain marker for FAT16
	fat16Size = 2      // bytes per FAT16 table entry

	// FAT32 constants.
	fat32EOF  = 0x0FFFFFF8 // end-of-chain marker for FAT32
	fat32Mask = 0x0FFFFFFF // masks out reserved high bits in FAT32 entries
	fat32Size = 4          // bytes per FAT32 table entry

	// Common boot sector field offsets.
	oemOff      = 3  // OEM name string offset
	oemLen      = 8  // OEM name length in bytes
	bytesPerSec = 11 // bytes per sector, 16-bit
	secPerClust = 13 // sectors per cluster, 8-bit
	reservedSec = 14 // reserved sectors, 16-bit
	numFATs     = 16 // number of FAT copies, 8-bit
	rootEnts    = 17 // root directory entry count, 16-bit
	totSec16    = 19 // total sectors if under 65536, 16-bit
	fatSize16   = 22 // sectors per FAT for FAT12 and FAT16, 16-bit
	totSec32    = 32 // total sectors for large volumes, 32-bit
	fatSize32   = 36 // sectors per FAT for FAT32, 32-bit
	labelLen    = 11 // length of volume label field in bytes

	// FAT12 and FAT16 extended boot sector offsets.
	label16 = 43 // volume label offset

	// FAT32 extended boot sector offsets.
	rootClust = 44 // root directory cluster, 32-bit
	label32   = 71 // volume label offset

	format = "fat %s: %w"
)

// Header describes a file entry in a FAT disk image.
type Header struct {
	Name      string    // file path inside the image
	Size      uint32    // file size in bytes
	Created   time.Time // creation timestamp (VFAT/Win95+), zero if unset
	Accessed  time.Time // last access date (VFAT/Win95+), zero if unset
	Modified  time.Time // last modification time
	Attribute byte      // DOS file attribute flags
}

// File represents a file entry inside a FAT disk image.
type File struct {
	Header

	startCluster uint32 // first cluster of the file data
	fs           *fatFS // parent filesystem reader
}

// Open returns a ReadCloser that provides access to the uncompressed file contents.
func (f *File) Open() (io.ReadCloser, error) {
	if f.Size == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	err := f.fs.validateChain(f.startCluster, int64(f.Size))
	if err != nil {
		return nil, fmt.Errorf(format, "open "+f.Name, err)
	}

	return &chainReader{
		fs:        f.fs,
		cluster:   f.startCluster,
		remaining: int64(f.Size),
		buf:       make([]byte, f.fs.clusterSize),
		pos:       int(f.fs.clusterSize),
		eof:       false,
		err:       nil,
	}, nil
}

// validateChain walks FAT links without reading file data or allocating a seen map,
// ensuring the chain covers size bytes and stays within valid cluster bounds.
func (fs *fatFS) validateChain(cluster uint32, size int64) error {
	need := (size + fs.clusterSize - 1) / fs.clusterSize
	for i := range need {
		if cluster < firstClust {
			return ErrCorrupt
		}
		offset := fs.dataOffset + int64(cluster-firstClust)*fs.clusterSize
		if offset < 0 || offset+fs.clusterSize > fs.size {
			return ErrCorrupt
		}
		if i+1 == need {
			return nil
		}
		next, eof, err := fs.next(cluster)
		if err != nil {
			return err
		}
		if eof {
			return ErrCorrupt
		}
		cluster = next
	}
	return nil
}

type chainReader struct {
	fs        *fatFS
	cluster   uint32
	remaining int64
	buf       []byte
	pos       int
	eof       bool
	err       error
}

func (c *chainReader) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	if c.remaining <= 0 {
		return 0, io.EOF
	}
	if c.pos >= len(c.buf) {
		err := c.loadCluster()
		if err != nil {
			c.err = err
			return 0, err
		}
	}

	avail := min(int64(len(c.buf)-c.pos), c.remaining)
	n := copy(p, c.buf[c.pos:c.pos+int(avail)])
	c.pos += n
	c.remaining -= int64(n)
	return n, nil
}

func (c *chainReader) Close() error {
	return nil
}

func (c *chainReader) loadCluster() error {
	if c.eof || c.cluster < firstClust {
		return ErrCorrupt
	}

	offset := c.fs.dataOffset + int64(c.cluster-firstClust)*c.fs.clusterSize
	if offset < 0 || offset+c.fs.clusterSize > c.fs.size {
		return ErrCorrupt
	}
	_, err := c.fs.r.ReadAt(c.buf, offset)
	if err != nil {
		return fmt.Errorf("fat read cluster %d: %w", c.cluster, err)
	}
	c.pos = 0

	if c.remaining <= c.fs.clusterSize {
		c.eof = true
		return nil
	}

	next, eof, err := c.fs.next(c.cluster)
	if err != nil {
		return err
	}
	c.eof = eof
	c.cluster = next
	return nil
}

// Reader provides read access to the files in a FAT disk image.
type Reader struct {
	File   []*File // files discovered in the image
	Volume string  // volume label from the boot sector
	OEM    string  // OEM identifier from the boot sector (e.g. "MSDOS5.0")
	Type   Type    // FAT12, FAT16, or FAT32
}

// ReadCloser is a Reader that must be closed when no longer needed.
type ReadCloser struct {
	Reader

	f *os.File // underlying image file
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
	fs, err := read(r, size)
	if err != nil {
		return nil, err
	}

	w := &walker{
		fs:      fs,
		visited: make(map[uint32]bool),
		files:   nil,
	}
	if fs.fatType == FAT32 {
		err = w.dir("", fs.rootCluster, 0)
	} else {
		err = w.root()
	}
	if err != nil {
		return nil, err
	}

	return &Reader{
		File:   w.files,
		Volume: fs.volumeID,
		OEM:    fs.oem,
		Type:   fs.fatType,
	}, nil
}

type fatFS struct {
	r           io.ReaderAt // underlying disk image
	size        int64       // total image size in bytes
	fatType     Type        // FAT12, FAT16, or FAT32
	clusterSize int64       // bytes per cluster
	fatBytes    []byte      // raw file allocation table
	rootOffset  int64       // byte offset of fixed root directory
	rootSize    int64       // byte size of fixed root directory
	rootCluster uint32      // first cluster of FAT32 root directory
	dataOffset  int64       // byte offset of cluster 2
	volumeID    string      // volume label from boot sector
	oem         string      // OEM identifier from boot sector
}

type bootSector struct {
	sectorSize  int64 // bytes per sector
	perCluster  int64 // sectors per cluster
	reserved    int64 // reserved sectors before the first FAT
	fats        int64 // number of FAT copies
	rootEntries int64 // root directory entry count
	totalSecs   int64 // total sectors in volume
	fatSectors  int64 // sectors per FAT table
}

// valid reports whether the boot sector geometry values are usable.
func (b bootSector) valid() bool {
	return b.sectorSize >= bootSize && b.sectorSize&(b.sectorSize-1) == 0 &&
		b.perCluster > 0 && b.perCluster&(b.perCluster-1) == 0 &&
		b.fats > 0 && b.reserved > 0 &&
		b.totalSecs > 0 && b.fatSectors > 0
}

// parseBootSector reads geometry fields from a 512-byte FAT boot sector.
func parseBootSector(bpb [bootSize]byte) bootSector {
	bs := bootSector{
		sectorSize:  int64(binary.LittleEndian.Uint16(bpb[bytesPerSec : bytesPerSec+2])),
		perCluster:  int64(bpb[secPerClust]),
		reserved:    int64(binary.LittleEndian.Uint16(bpb[reservedSec : reservedSec+2])),
		fats:        int64(bpb[numFATs]),
		rootEntries: int64(binary.LittleEndian.Uint16(bpb[rootEnts : rootEnts+2])),
		totalSecs:   int64(binary.LittleEndian.Uint16(bpb[totSec16 : totSec16+2])),
		fatSectors:  int64(binary.LittleEndian.Uint16(bpb[fatSize16 : fatSize16+2])),
	}
	if bs.totalSecs == 0 {
		bs.totalSecs = int64(binary.LittleEndian.Uint32(bpb[totSec32 : totSec32+4]))
	}
	if bs.fatSectors == 0 {
		bs.fatSectors = int64(binary.LittleEndian.Uint32(bpb[fatSize32 : fatSize32+4]))
	}
	return bs
}

// read parses the FAT boot sector and loads the file allocation table.
func read(r io.ReaderAt, size int64) (*fatFS, error) {
	if size < bootSize {
		return nil, ErrFormat
	}
	var bpb [bootSize]byte
	_, err := r.ReadAt(bpb[:], 0)
	if err != nil {
		return nil, fmt.Errorf(format, "read boot sector", err)
	}

	bs := parseBootSector(bpb)
	if !bs.valid() {
		return nil, ErrFormat
	}

	rootSectors := (bs.rootEntries*entrySize + bs.sectorSize - 1) / bs.sectorSize
	dataStart := bs.reserved + bs.fats*bs.fatSectors + rootSectors
	if dataStart >= bs.totalSecs {
		return nil, ErrFormat
	}

	fatType := classify((bs.totalSecs - dataStart) / bs.perCluster)
	label, oem, rootCluster := extended(bpb[:], fatType)

	tableOff := bs.reserved * bs.sectorSize
	tableLen := bs.fatSectors * bs.sectorSize
	if tableOff+tableLen > size || tableLen > maxFATRead {
		return nil, ErrFormat
	}
	table := make([]byte, tableLen)
	_, err = r.ReadAt(table, tableOff)
	if err != nil {
		return nil, fmt.Errorf(format, "read table", err)
	}

	return &fatFS{
		r:           r,
		size:        size,
		fatType:     fatType,
		clusterSize: bs.sectorSize * bs.perCluster,
		fatBytes:    table,
		rootOffset:  (bs.reserved + bs.fats*bs.fatSectors) * bs.sectorSize,
		rootSize:    rootSectors * bs.sectorSize,
		rootCluster: rootCluster,
		dataOffset:  dataStart * bs.sectorSize,
		volumeID:    label,
		oem:         oem,
	}, nil
}

// classify returns the FAT variant implied by the data cluster count.
func classify(clusters int64) Type {
	if clusters < fat12Max {
		return FAT12
	}
	if clusters < fat16Max {
		return FAT16
	}
	return FAT32
}

// extended extracts the volume label, OEM name, and FAT32 root directory cluster.
func extended(sector []byte, t Type) (string, string, uint32) {
	oem := strings.Trim(string(sector[oemOff:oemOff+oemLen]), " \x00")
	if t == FAT32 {
		rootCluster := binary.LittleEndian.Uint32(sector[rootClust:rootClust+4]) & fat32Mask
		return strings.Trim(string(sector[label32:label32+labelLen]), " \x00"), oem, rootCluster
	}
	return strings.Trim(string(sector[label16:label16+labelLen]), " \x00"), oem, 0
}

// next looks up the cluster and reports whether it ends the chain.
func (fs *fatFS) next(cluster uint32) (uint32, bool, error) {
	switch fs.fatType {
	case FAT12:
		// Each FAT12 entry is 12 bits, so two entries share 3 bytes.
		offset := int(cluster + cluster/2)
		if offset+1 >= len(fs.fatBytes) {
			return 0, false, ErrCorrupt
		}
		entry := uint32(binary.LittleEndian.Uint16(fs.fatBytes[offset : offset+2]))
		if cluster&1 != 0 {
			entry >>= fat12Shift // odd cluster uses the high 12 bits
		} else {
			entry &= fat12Mask // even cluster uses the low 12 bits
		}
		return entry, entry >= fat12EOF, nil

	case FAT16:
		offset := int(cluster) * fat16Size
		if offset+1 >= len(fs.fatBytes) {
			return 0, false, ErrCorrupt
		}
		entry := uint32(binary.LittleEndian.Uint16(fs.fatBytes[offset : offset+2]))
		return entry, entry >= fat16EOF, nil

	case FAT32:
		offset := int(cluster) * fat32Size
		if offset+3 >= len(fs.fatBytes) {
			return 0, false, ErrCorrupt
		}
		entry := binary.LittleEndian.Uint32(fs.fatBytes[offset:offset+4]) & fat32Mask
		return entry, entry >= fat32EOF, nil

	default:
		return 0, false, ErrFormat
	}
}

// chain reads data from a cluster chain starting at cluster, up to limit bytes if non-negative.
func (fs *fatFS) chain(cluster uint32, limit int64) ([]byte, error) {
	if cluster < firstClust {
		return nil, ErrCorrupt
	}
	var out bytes.Buffer
	seen := make(map[uint32]bool)
	buf := make([]byte, fs.clusterSize)

	for {
		if cluster < firstClust || seen[cluster] {
			return nil, ErrCorrupt
		}
		seen[cluster] = true

		offset := fs.dataOffset + int64(cluster-firstClust)*fs.clusterSize
		if offset < 0 || offset+fs.clusterSize > fs.size {
			return nil, ErrCorrupt
		}

		_, err := fs.r.ReadAt(buf, offset)
		if err != nil {
			return nil, fmt.Errorf("fat read cluster %d: %w", cluster, err)
		}

		write := fs.clusterSize
		if limit >= 0 && int64(out.Len())+write > limit {
			write = limit - int64(out.Len())
		}
		out.Write(buf[:write])
		if limit >= 0 && int64(out.Len()) >= limit {
			return out.Bytes(), nil
		}

		next, eof, err := fs.next(cluster)
		if err != nil {
			return nil, err
		}
		if eof {
			return out.Bytes(), nil
		}
		cluster = next
	}
}

// ExtractAll extracts files to dst. If targets are provided, only matching
// entries are extracted.
func (r *Reader) ExtractAll(dst string, targets ...string) error {
	err := os.MkdirAll(dst, dirPerm)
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
			err = root.MkdirAll(dir, dirPerm)
			if err != nil {
				return fmt.Errorf(format, "mkdir "+dir, err)
			}
		}

		err = extract(root, f, rel)
		if err != nil {
			return err
		}
	}
	return nil
}

// extract writes a single FAT file into root name and restores its modification time.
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
