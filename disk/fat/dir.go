package fat

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/bengarrett/library/dostime"
)

// Directory entry attributes and limits.
const (
	volIDAttr   = 0x08 // volume label entry
	dirAttr     = 0x10 // subdirectory entry
	longAttr    = 0x0F // VFAT long filename entry
	deletedMark = 0xE5 // marker for deleted entries
	maxDepth    = 64   // maximum subdirectory nesting depth
	clusterHi   = 16   // bit shift for FAT32 high cluster word
)

// VFAT long filename entry layout.
const (
	chunk1Start = 1      // first name chunk byte offset
	chunk1Len   = 5      // first name chunk UTF-16 code units
	chunk2Start = 14     // second name chunk byte offset
	chunk2Len   = 6      // second name chunk UTF-16 code units
	chunk3Start = 28     // third name chunk byte offset
	chunk3Len   = 2      // third name chunk UTF-16 code units
	padChar     = 0xFFFF // unused UTF-16 padding value
	checksumOff = 13     // short name checksum byte offset
	rotShift    = 7      // rotate shift for checksum calculation
)

type walker struct {
	fs      *fatFS          // parent filesystem reader
	visited map[uint32]bool // seen directory clusters to prevent loops
	files   []*File         // collected file entries
}

// root reads the fixed root directory region used by FAT12 and FAT16.
func (w *walker) root() error {
	if w.fs.rootOffset < 0 || w.fs.rootOffset+w.fs.rootSize > w.fs.size {
		return ErrFormat
	}

	buf := make([]byte, w.fs.rootSize)
	_, err := w.fs.r.ReadAt(buf, w.fs.rootOffset)
	if err != nil {
		return fmt.Errorf("fat read root directory: %w", err)
	}

	return w.entries(buf, "", 0)
}

// dir reads a directory stored across a cluster chain.
func (w *walker) dir(prefix string, start uint32, depth int) error {
	if depth > maxDepth || w.visited[start] {
		return nil
	}
	w.visited[start] = true

	buf, err := w.fs.chain(start, maxFATRead)
	if err != nil {
		return err
	}
	return w.entries(buf, prefix, depth)
}

// entries scans raw 32-byte directory entries and collects files and subdirectories.
func (w *walker) entries(buf []byte, prefix string, depth int) error {
	var longNames []string
	var checksum byte
	for off := 0; off+entrySize <= len(buf); off += entrySize {
		entry := buf[off : off+entrySize]
		if entry[0] == 0 {
			break
		}
		if entry[0] == deletedMark {
			longNames = nil
			continue
		}

		attr := entry[11]
		if attr == longAttr {
			if len(longNames) == 0 {
				checksum = entry[checksumOff]
			}
			longNames = append(longNames, longName(entry))
			continue
		}

		if attr&volIDAttr != 0 {
			if prefix == "" {
				if lbl := strings.Trim(string(entry[0:11]), " \x00"); lbl != "" {
					w.fs.volumeID = lbl
				}
			}
			longNames = nil
			continue
		}

		name := filename(entry, longNames, checksum)
		longNames = nil
		err := w.add(entry, prefix, name, depth)
		if err != nil {
			return err
		}
	}
	return nil
}

// add appends a file entry or recurses into a subdirectory.
func (w *walker) add(entry []byte, prefix, name string, depth int) error {
	if name == "" || name == "." || name == ".." {
		return nil
	}
	if prefix != "" {
		name = prefix + "/" + name
	}

	cluster := uint32(binary.LittleEndian.Uint16(entry[26:28]))
	if w.fs.fatType == FAT32 {
		cluster |= uint32(binary.LittleEndian.Uint16(entry[20:22])) << clusterHi
	}

	attr := entry[11]
	if attr&dirAttr != 0 {
		if cluster >= firstClust {
			return w.dir(name, cluster, depth+1)
		}
		return nil
	}

	const (
		maxTenths  = 200
		tenthToDur = 10 * time.Millisecond
	)
	created := dostime.UTC(
		binary.LittleEndian.Uint16(entry[16:18]),
		binary.LittleEndian.Uint16(entry[14:16]),
	)
	if !created.IsZero() && entry[13] < maxTenths {
		created = created.Add(time.Duration(entry[13]) * tenthToDur)
	}
	accessed := dostime.UTC(binary.LittleEndian.Uint16(entry[18:20]), 0)

	w.files = append(w.files, &File{
		Name:     name,
		Size:     binary.LittleEndian.Uint32(entry[28:32]),
		Created:  created,
		Accessed: accessed,
		Modified: dostime.UTC(
			binary.LittleEndian.Uint16(entry[24:26]),
			binary.LittleEndian.Uint16(entry[22:24])),
		Attribute:    attr,
		startCluster: cluster,
		fs:           w.fs,
	})
	return nil
}

// checksum computes the VFAT checksum for an 11-byte short filename.
func checksum(name []byte) byte {
	var sum byte
	for _, b := range name {
		sum = ((sum & 1) << rotShift) + (sum >> 1) + b
	}
	return sum
}

// filename returns the verified long filename, or falls back to the 8.3 short name.
func filename(entry []byte, longNames []string, sum byte) string {
	if len(longNames) > 0 && checksum(entry[0:11]) == sum {
		var sb strings.Builder
		for _, part := range slices.Backward(longNames) {
			sb.WriteString(part)
		}
		if s := sb.String(); s != "" {
			return s
		}
	}

	base := strings.TrimRight(string(entry[0:8]), " ")
	ext := strings.TrimRight(string(entry[8:11]), " ")
	if ext != "" {
		return base + "." + ext
	}
	return base
}

// longName extracts the UTF-16 characters from a VFAT long filename entry.
func longName(entry []byte) string {
	var chars []uint16
	appendChunk := func(start, count int) {
		for i := range count {
			u := binary.LittleEndian.Uint16(entry[start+i*2 : start+i*2+2])
			if u == 0 || u == padChar {
				return
			}
			chars = append(chars, u)
		}
	}
	appendChunk(chunk1Start, chunk1Len)
	appendChunk(chunk2Start, chunk2Len)
	appendChunk(chunk3Start, chunk3Len)
	return string(utf16.Decode(chars))
}
