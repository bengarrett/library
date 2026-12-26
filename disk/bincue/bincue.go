// Package bincue reads raw CDRWIN BIN disc images and CUE sheets.
//
// A raw CD-ROM BIN file stores 2352-byte physical sectors alongside each
// 2048-byte logical data sector. Reader strips that raw framing and exposes
// a standard io.ReaderAt so it can be passed directly to package
// [github.com/bengarrett/library/disk/iso9660] to list and extract files.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
package bincue

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
)

var (
	ErrFormat = errors.New("bincue: invalid format")
	ErrMode   = errors.New("bincue: unsupported track mode")
)

// Mode identifies the CD-ROM sector layout of a BIN track.
type Mode int

const (
	Unknown  Mode = iota // unrecognized sector layout
	Raw1                 // 2352-byte raw Mode 1 sectors with a 16-byte header
	Raw2                 // 2352-byte raw Mode 2 XA sectors with a 24-byte header
	Cooked               // standard 2048-byte ISO 9660 sectors
	Formless             // 2336-byte Mode 2 sectors with an 8-byte header
	Audio                // 2352-byte CD-DA audio sectors
)

const (
	isoMagic   = "CD001" // ISO 9660 identifier string
	sectorSize = 2048    // standard data sector size in bytes
	rawSize    = 2352    // full raw CD-ROM sector size
	shortSize  = 2336    // Mode 2 sector without sync or header
	raw1Off    = 16      // header bytes before Mode 1 data
	raw2Off    = 24      // header bytes before Mode 2 XA data
	shortOff   = 8       // header bytes before formless Mode 2 data
	syncLen    = 12      // length of raw sector sync pattern
	modeOff    = 15      // byte offset of the mode indicator
	mode1      = 1       // raw header value for Mode 1
	mode2      = 2       // raw header value for Mode 2
	pvdSector  = 16      // sector index of the primary volume descriptor
	pvdOff     = pvdSector * sectorSize

	format = "bincue %s: %w"
)

// syncPattern returns the 12-byte sync header at the start of raw CD-ROM sectors.
func syncPattern() [syncLen]byte {
	return [syncLen]byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00}
}

func (m Mode) layout() (sector, offset int64, err error) { //nolint:nonamedreturns
	switch m {
	case Raw1:
		return rawSize, raw1Off, nil
	case Raw2:
		return rawSize, raw2Off, nil
	case Cooked:
		return sectorSize, 0, nil
	case Formless:
		return shortSize, shortOff, nil
	case Unknown, Audio:
		return 0, 0, ErrMode
	default:
		return 0, 0, ErrMode
	}
}

// Detect inspects the opening sectors of r to determine its CD-ROM mode.
func Detect(r io.ReaderAt, size int64) (Mode, error) {
	if size < sectorSize {
		return Unknown, ErrFormat
	}

	var header [modeOff + 1]byte
	_, err := r.ReadAt(header[:], 0)
	if err != nil {
		return Unknown, fmt.Errorf(format, "detect mode", err)
	}

	sync := syncPattern()
	if bytes.Equal(header[:syncLen], sync[:]) && size%rawSize == 0 {
		switch header[modeOff] {
		case mode1:
			return Raw1, nil
		case mode2:
			return Raw2, nil
		default:
			return Unknown, ErrFormat
		}
	}

	const pvdSize = 1 + len(isoMagic) // type byte plus magic identifier
	if size >= int64(pvdOff+pvdSize) && size%sectorSize == 0 {
		var pvd [pvdSize]byte // primary volume descriptor
		_, err = r.ReadAt(pvd[:], pvdOff)
		if err == nil && string(pvd[1:]) == isoMagic {
			return Cooked, nil
		}
	}

	return Unknown, ErrFormat
}

// Reader provides logical 2048-byte sector access over a raw BIN image.
type Reader struct {
	r          io.ReaderAt // underlying raw image
	mode       Mode        // detected or configured sector mode
	sectorSize int64       // physical sector size in bytes
	dataOffset int64       // header bytes before logical data
	sectors    int64       // total number of sectors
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

// OpenReader opens the named bin image and autodetects its mode.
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

// NewReader autodetects the sector mode of r and returns a logical Reader.
func NewReader(r io.ReaderAt, size int64) (*Reader, error) {
	mode, err := Detect(r, size)
	if err != nil {
		return nil, err
	}
	return NewReaderMode(r, size, mode)
}

// NewReaderMode returns a logical Reader for r using an explicit sector mode.
func NewReaderMode(r io.ReaderAt, size int64, mode Mode) (*Reader, error) {
	sectorSize, dataOffset, err := mode.layout()
	if err != nil {
		return nil, err
	}
	if size < sectorSize || size%sectorSize != 0 {
		return nil, ErrFormat
	}

	return &Reader{
		r:          r,
		mode:       mode,
		sectorSize: sectorSize,
		dataOffset: dataOffset,
		sectors:    size / sectorSize,
	}, nil
}

// Mode returns the detected or configured CD-ROM sector mode.
func (r *Reader) Mode() Mode {
	return r.mode
}

// Size returns the total logical size in bytes.
func (r *Reader) Size() int64 {
	return r.sectors * sectorSize
}

// ReadAt reads the length of p logical bytes starting at byte offset.
func (r *Reader) ReadAt(p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, ErrFormat
	}
	totalSize := r.Size()
	if offset >= totalSize {
		return 0, io.EOF
	}

	var total int
	for total < len(p) && offset < totalSize {
		sector := offset / sectorSize
		inSector := offset % sectorSize
		chunk := min(int64(len(p)-total), sectorSize-inSector)
		physOff := sector*r.sectorSize + r.dataOffset + inSector

		n, err := r.r.ReadAt(p[total:total+int(chunk)], physOff)
		total += n
		offset += int64(n)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if total == len(p) {
					return total, nil
				}
				return total, io.EOF
			}
			return total, fmt.Errorf(format, fmt.Sprintf("read sector %d", sector), err)
		}
	}

	if total < len(p) {
		return total, io.EOF
	}
	return total, nil
}
