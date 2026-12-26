// Package cp2 decodes Copy II PC floppy disk images into raw sector images.
//
// The resulting .img images are suitable for FAT filesystem readers.
//
// In 2002, [Ryan Underwood wrote] that Copy II PC was first released in 1983 by
// Central Point Software. The company formed in 1981 and released the hugely popular
// Copy ][ on for Apple's microcomputers. Their edition for the IBM PC was published
// in 1983 as Copy II PC and both titles permitted the duplication of copy-protected
// floppy disk software.
//
// Central Point later released a hardware board to handle more complex schemes,
// known as the Central Point [Option Board]. Copy II PC released 6 versions
// between 1983 and 1990.
//
// It seems the .cp2 file extension was not official, nor created by Central Point.
// Instead in 1986, a well known Californian pirate group, Software Pirates, INC.
// developed a complementary tool named [SNATCH-IT], that dumped the Copy II PC
// process to a file that is readable in Microsoft and PC-DOS, and could be
// shared online over bulletin boards.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [Ryan Underwood wrote]: http://retro.icequake.net/dob/
// [Option Board]: http://archive.org/details/copy-ii-pc-option-board-diskette-duplication-system-manual-central-point-software
// [SNATCH-IT]: https://defacto2.net/f/b81ea05
//
//nolint:lll
package cp2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

var ErrInvalid = errors.New("cp2: invalid disk image")

const (
	// CP2 container layout.
	headerLen   = 30  // file banner header length in bytes
	groupHdr    = 3   // track group header length in bytes
	countOff    = 1   // offset of sector count within a track header
	trackStride = 387 // 3-byte track header + 24 * 16-byte sector entries
	entryLen    = 16  // sector descriptor entry size in bytes
	dataHdr     = 4   // data block header length in bytes

	// Sector descriptor field offsets within a 16-byte entry.
	cylOff  = 3 // cylinder number offset
	headOff = 4 // head number offset
	numOff  = 5 // sector number offset
	sizeOff = 6 // sector size code offset
	dataOff = 7 // data offset field

	// Floppy geometry and sector sizing.
	baseSecLen  = 128 // base sector length for size code 0
	sectorSize  = 512 // standard floppy sector size in bytes
	maxSizeCode = 6   // maximum supported size code
	maxSectors  = 24  // maximum sectors per track
	maxCyls     = 85  // maximum cylinder count
	maxHeads    = 2   // maximum head count

	// Safety limits.
	maxImageSize = 4 * 1024 * 1024 // 4 MiB safety cap

	format = "cp2 %s: %w"
)

// Image holds the reconstructed raw floppy disk image, banner, version, and geometry.
type Image struct {
	Data            []byte // reconstructed raw floppy disk image
	Banner          string // header banner text
	Version         string // parsed release version string
	Cylinders       int    // number of cylinders
	Heads           int    // number of heads
	SectorsPerTrack int    // maximum sectors per track
}

type sectorKey struct {
	cylinder int // cylinder index
	head     int // head index
	sector   int // one-based sector number
}

// Open opens and decodes the named image file.
func Open(name string) (*Image, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf(format, "open "+name, err)
	}
	defer f.Close()
	return Read(f)
}

// Read decodes a stream into a raw sector Image.
func Read(r io.Reader) (*Image, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxImageSize+1))
	if err != nil {
		return nil, fmt.Errorf(format, "read", err)
	}

	if len(raw) < headerLen+trackStride+dataHdr || len(raw) > maxImageSize {
		return nil, ErrInvalid
	}

	index := int(binary.LittleEndian.Uint16(raw[headerLen : headerLen+2]))
	if _, ok := tracks(index); !ok || headerLen+index+dataHdr > len(raw) {
		return nil, ErrInvalid
	}

	d := decoder{
		raw:     raw,
		sectors: make(map[sectorKey][]byte, len(raw)/sectorSize),
		geo:     geometry{cylinder: 0, head: 0, sector: 0},
	}

	offset := headerLen
	for offset+dataHdr < len(raw) {
		next, ok := d.group(offset)
		if !ok {
			break
		}
		offset = next
	}

	if len(d.sectors) == 0 || d.geo.sector == 0 {
		return nil, ErrInvalid
	}

	cyls := d.geo.cylinder + 1
	heads := d.geo.head + 1
	img := make([]byte, cyls*heads*d.geo.sector*sectorSize)
	for k, buf := range d.sectors {
		address := (k.cylinder*heads+k.head)*d.geo.sector + (k.sector - 1)
		copy(img[address*sectorSize:(address+1)*sectorSize], buf)
	}

	banner := strings.TrimRight(string(raw[:headerLen]), "\x00 ")
	return &Image{
		Data:            img,
		Banner:          banner,
		Version:         version(banner),
		Cylinders:       cyls,
		Heads:           heads,
		SectorsPerTrack: d.geo.sector,
	}, nil
}

// version extracts the release version string from the image banner.
func version(banner string) string {
	const prefix = "Release "
	_, after, ok := strings.Cut(banner, prefix)
	if !ok {
		return ""
	}
	if i := strings.IndexAny(after, "$ \x00"); i >= 0 {
		after = after[:i]
	}
	return strings.TrimSpace(after)
}

type geometry struct {
	cylinder int // highest seen cylinder index
	head     int // highest seen head index
	sector   int // highest seen sector number
}

// tracks returns the number described by an index block of length index.
func tracks(index int) (int, bool) {
	if index >= groupHdr+trackStride && (index-groupHdr)%trackStride == 0 {
		return (index - groupHdr) / trackStride, true
	}
	if index >= 1+trackStride && (index-1)%trackStride == 0 {
		return (index - 1) / trackStride, true
	}
	return 0, false
}

type decoder struct {
	raw     []byte               // raw cp2 image bytes
	sectors map[sectorKey][]byte // decoded sector slices keyed by geometry
	geo     geometry             // highest seen geometry bounds
}

// group decodes one track group starting at offset and returns the next group.
func (d *decoder) group(offset int) (int, bool) {
	index := int(binary.LittleEndian.Uint16(d.raw[offset : offset+2]))
	numTracks, ok := tracks(index)
	if !ok || offset+index+dataHdr > len(d.raw) {
		return 0, false
	}

	size := int(binary.LittleEndian.Uint16(d.raw[offset+index+2 : offset+index+4]))
	start := offset + index + dataHdr
	if size == 0 || start+size > len(d.raw) {
		return 0, false
	}

	base, ok := d.smallest(offset, numTracks)
	if !ok {
		return start + size, true
	}

	g := trackGroup{start: start, len: size, base: base}
	for t := range numTracks {
		d.track(offset+groupHdr+t*trackStride, g)
	}
	return start + size, true
}

type trackGroup struct {
	start int // start offset of group sector data in raw
	len   int // byte length of group sector data
	base  int // smallest sector data offset in the group
}

// track extracts valid sectors from a single track entry into d.sectors.
func (d *decoder) track(offset int, g trackGroup) {
	secs := min(int(d.raw[offset+countOff]), maxSectors)
	for sec := range secs {
		secOffset := offset + groupHdr + sec*entryLen
		sizeCode := d.raw[secOffset+sizeOff]
		if sizeCode > maxSizeCode {
			continue
		}

		relOffset := int(binary.LittleEndian.Uint16(d.raw[secOffset+dataOff:secOffset+dataOff+2])) - g.base
		secSize := baseSecLen << sizeCode
		if relOffset < 0 || relOffset+secSize > g.len || secSize != sectorSize {
			continue
		}
		sec := int(d.raw[secOffset+numOff])
		cyl, head := int(d.raw[secOffset+cylOff]), int(d.raw[secOffset+headOff])
		if cyl < maxCyls && head < maxHeads && sec >= 1 && sec <= maxSectors {
			d.sectors[sectorKey{cylinder: cyl, head: head, sector: sec}] = d.raw[g.start+relOffset : g.start+relOffset+secSize]
			d.geo.cylinder = max(d.geo.cylinder, cyl)
			d.geo.head = max(d.geo.head, head)
			d.geo.sector = max(d.geo.sector, sec)
		}
	}
}

// smallest finds the smallest sector data offset in a track group.
func (d *decoder) smallest(offset, numTracks int) (int, bool) {
	found := false
	best := 0
	for track := range numTracks {
		trackOffset := offset + groupHdr + track*trackStride
		count := min(int(d.raw[trackOffset+countOff]), maxSectors)
		for sec := range count {
			secOffset := trackOffset + groupHdr + sec*entryLen
			if d.raw[secOffset+sizeOff] > maxSizeCode {
				continue
			}
			dataOffset := int(binary.LittleEndian.Uint16(d.raw[secOffset+dataOff : secOffset+dataOff+2]))
			if !found || dataOffset < best {
				best = dataOffset
				found = true
			}
		}
	}
	return best, found
}
