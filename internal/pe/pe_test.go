package pe_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/bengarrett/library/internal/pe"
)

func buildMinimalPE() []byte {
	const (
		peOff   = 0x40
		optSize = 0xE0
		rawOff  = 0x200
		rawSize = 0x100
	)
	buf := make([]byte, rawOff+rawSize)
	binary.LittleEndian.PutUint16(buf[0:2], pe.DOSMagic)
	binary.LittleEndian.PutUint32(buf[pe.OffsetField:pe.OffsetField+4], peOff)
	binary.LittleEndian.PutUint32(buf[peOff:peOff+4], pe.Magic)
	binary.LittleEndian.PutUint16(buf[peOff+6:peOff+8], 1)
	binary.LittleEndian.PutUint16(buf[peOff+20:peOff+22], optSize)
	dir := peOff + pe.OptionalOffset + pe.DirectoryOffset + pe.ImportDir*pe.DirectorySize
	binary.LittleEndian.PutUint32(buf[dir:dir+4], 0x1010)
	binary.LittleEndian.PutUint32(buf[dir+4:dir+8], 0x20)
	sec := buf[peOff+pe.OptionalOffset+optSize:]
	copy(sec[:8], ".text")
	binary.LittleEndian.PutUint32(sec[pe.SectionVSizeOffset:pe.SectionVSizeOffset+4], rawSize)
	binary.LittleEndian.PutUint32(sec[pe.SectionVAOffset:pe.SectionVAOffset+4], 0x1000)
	binary.LittleEndian.PutUint32(sec[pe.SectionRawSizeOffset:pe.SectionRawSizeOffset+4], rawSize)
	binary.LittleEndian.PutUint32(sec[pe.SectionRawPtrOffset:pe.SectionRawPtrOffset+4], rawOff)
	copy(buf[rawOff+0x10:], "KERNEL32.DLL\x00")
	return buf
}

func TestParseAndLookup(t *testing.T) {
	data := buildMinimalPE()
	file, err := pe.Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if _, ok := file.FindSection(".text"); !ok {
		t.Fatal("missing .text section")
	}
	if _, ok := file.FindSection(".nope"); ok {
		t.Fatal("unexpected .nope section")
	}
	dir, ok := file.Directory(data, pe.ImportDir)
	if !ok || dir.RVA != 0x1010 || dir.Size != 0x20 {
		t.Fatalf("unexpected import directory: %+v ok=%v", dir, ok)
	}
	name, ok := file.ReadCString(data, dir.RVA)
	if !ok || !bytes.Equal(name, []byte("KERNEL32.DLL\x00")) {
		t.Fatalf("unexpected string: %q ok=%v", name, ok)
	}
	sliced := file.SliceRVA(data, 0x1010, 8)
	if !bytes.Equal(sliced, []byte("KERNEL32")) {
		t.Fatalf("unexpected slice: %q", sliced)
	}
	if file.LastRawEnd() != 0x300 {
		t.Fatalf("unexpected LastRawEnd: %#x", file.LastRawEnd())
	}
}

func TestParseErrors(t *testing.T) {
	_, err := pe.Parse([]byte("not a pe"))
	if !errors.Is(err, pe.ErrFormat) {
		t.Fatalf("expected ErrFormat, got %v", err)
	}
	buf := buildMinimalPE()
	buf[0x40] = 'X'
	_, err = pe.Parse(buf)
	if !errors.Is(err, pe.ErrFormat) {
		t.Fatalf("expected ErrFormat for bad signature, got %v", err)
	}
}
