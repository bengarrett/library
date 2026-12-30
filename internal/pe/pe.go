// Package pe provides minimal Win32 PE header, section, and RVA helpers for
// unpackers.
package pe

import (
	"bytes"
	"encoding/binary"
	"errors"
)

var (
	ErrFormat    = errors.New("pe: invalid executable")
	ErrTruncated = errors.New("pe: truncated data")
)

// DOS and PE header layout constants.
const (
	DOSMagic             = 0x5A4D // "MZ"
	Magic                = 0x4550 // "PE\x00\x00"
	SignatureSize        = 4
	OffsetField          = 0x3C
	MinDOSHeader         = 0x40
	COFFSize             = 20
	OptionalOffset       = 24
	SectionSize          = 40
	MaxSections          = 96
	DirectoryOffset      = 96
	DirectorySize        = 8
	ExportDir            = 0
	ImportDir            = 1
	ResourceDir          = 2
	RelocDir             = 5
	ImageBaseOffset      = 28
	ImageSizeOffset      = 56
	HeaderSizeOffset     = 60
	SectionVSizeOffset   = 8
	SectionVAOffset      = 12
	SectionRawSizeOffset = 16
	SectionRawPtrOffset  = 20
	ImportDescSize       = 20
	ImportNameOffset     = 12
	ImportIATOffset      = 16
	OrdinalFlag          = 0x80000000
	ExportDirSize        = 40
	ExportNameOffset     = 12
	ExportFuncCountOff   = 20
	ExportNameCountOff   = 24
	ExportFuncsOffset    = 28
	ExportNamesOffset    = 32
	ExportOrdinalsOffset = 36
	RelocHeaderSize      = 8
	RelocHighLow         = 3
	RelocPageMask        = 0xFFF

	wordSize = 4
)

// Directory describes one PE optional header data directory entry.
type Directory struct {
	RVA  int
	Size int
}

// Section describes one PE section table entry.
type Section struct {
	Name        string
	VirtualSize int
	VirtualAddr int
	RawSize     int
	RawOffset   int
}

// File holds the parsed offset, optional header size, and section table of a
// PE binary.
type File struct {
	Offset   int
	OptSize  int
	Sections []Section
}

// Parse validates the DOS and PE signatures and parses the section table.
func Parse(data []byte) (File, error) {
	var zero File
	if len(data) < MinDOSHeader || binary.LittleEndian.Uint16(data[0:2]) != DOSMagic {
		return zero, ErrFormat
	}
	offset := int(binary.LittleEndian.Uint32(data[OffsetField : OffsetField+wordSize]))
	if offset < MinDOSHeader || offset+OptionalOffset > len(data) {
		return zero, ErrFormat
	}
	if binary.LittleEndian.Uint32(data[offset:offset+SignatureSize]) != Magic {
		return zero, ErrFormat
	}
	count := int(binary.LittleEndian.Uint16(data[offset+6 : offset+8]))
	optSize := int(binary.LittleEndian.Uint16(data[offset+20 : offset+22]))
	tableEnd := offset + OptionalOffset + optSize + count*SectionSize
	if count <= 0 || count > MaxSections || tableEnd > len(data) {
		return zero, ErrFormat
	}
	return File{
		Offset:   offset,
		OptSize:  optSize,
		Sections: ReadSections(data, offset+OptionalOffset+optSize, count),
	}, nil
}

// ReadSections decodes count section headers starting at base inside data.
func ReadSections(data []byte, base, count int) []Section {
	sections := make([]Section, count)
	for i := range count {
		entry := data[base+i*SectionSize:]
		sections[i] = Section{
			Name:        string(bytes.TrimRight(entry[:8], "\x00")),
			VirtualSize: int(binary.LittleEndian.Uint32(entry[SectionVSizeOffset : SectionVSizeOffset+wordSize])),
			VirtualAddr: int(binary.LittleEndian.Uint32(entry[SectionVAOffset : SectionVAOffset+wordSize])),
			RawSize:     int(binary.LittleEndian.Uint32(entry[SectionRawSizeOffset : SectionRawSizeOffset+wordSize])),
			RawOffset:   int(binary.LittleEndian.Uint32(entry[SectionRawPtrOffset : SectionRawPtrOffset+wordSize])),
		}
	}
	return sections
}

// FindSection returns the first section matching name.
func (f File) FindSection(name string) (Section, bool) {
	for _, sec := range f.Sections {
		if sec.Name == name {
			return sec, true
		}
	}
	var zero Section
	return zero, false
}

// Directory returns data directory entry index from the PE optional header.
func (f File) Directory(data []byte, index int) (Directory, bool) {
	var zero Directory
	if index < 0 || f.OptSize < DirectoryOffset+(index+1)*DirectorySize {
		return zero, false
	}
	pos := f.Offset + OptionalOffset + DirectoryOffset + index*DirectorySize
	if pos+DirectorySize > len(data) {
		return zero, false
	}
	return Directory{
		RVA:  int(binary.LittleEndian.Uint32(data[pos : pos+wordSize])),
		Size: int(binary.LittleEndian.Uint32(data[pos+wordSize : pos+DirectorySize])),
	}, true
}

// SliceRVA returns size bytes starting at rva from the first section holding it.
func (f File) SliceRVA(data []byte, rva, size int) []byte {
	if size < 0 {
		return nil
	}
	for _, sec := range f.Sections {
		if sec.RawSize == 0 || rva < sec.VirtualAddr || rva+size > sec.VirtualAddr+sec.RawSize {
			continue
		}
		off := sec.RawOffset + (rva - sec.VirtualAddr)
		if off < 0 || off+size > len(data) {
			return nil
		}
		return data[off : off+size]
	}
	return nil
}

// ReadCString returns a NUL-terminated byte slice starting at rva, including
// the trailing NUL byte.
func (f File) ReadCString(data []byte, rva int) ([]byte, bool) {
	for _, sec := range f.Sections {
		if sec.RawSize == 0 || rva < sec.VirtualAddr || rva >= sec.VirtualAddr+sec.RawSize {
			continue
		}
		off := sec.RawOffset + (rva - sec.VirtualAddr)
		if off < 0 || off >= len(data) {
			return nil, false
		}
		end := bytes.IndexByte(data[off:], 0)
		if end < 0 {
			return nil, false
		}
		return data[off : off+end+1], true
	}
	return nil, false
}

// LastRawEnd returns the highest end offset among all section raw data ranges.
func (f File) LastRawEnd() int {
	last := 0
	for _, sec := range f.Sections {
		end := sec.RawOffset + sec.RawSize
		if end > last {
			last = end
		}
	}
	return last
}
