package upx_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/upx"
)

func TestDecompressCOMAndSYS(t *testing.T) {
	cases := []struct {
		name   string
		packed string
		orig   string
	}{
		{"com default NRV2B filter 06", "testdata/D2_NRV2B.COM", "../testdata/D2.COM"},
		{"com brute NRV2B no filter", "testdata/D2_BRUTE.COM", "../testdata/D2.COM"},
		{"sys default NRV2B filter 06", "testdata/TEST_NRV2B.SYS", "testdata/TEST.SYS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			packed, err := os.ReadFile(tc.packed)
			if err != nil {
				t.Fatalf("read packed: %v", err)
			}
			want, err := os.ReadFile(tc.orig)
			if err != nil {
				t.Fatalf("read original: %v", err)
			}
			if !upx.IsEXE(packed) {
				t.Fatalf("IsEXE returned false for %s", tc.packed)
			}
			got, err := upx.Decompress(packed)
			if err != nil {
				t.Fatalf("Decompress failed: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("mismatch: got %d bytes, want %d bytes", len(got), len(want))
			}
		})
	}
}

func TestDecompressEXE(t *testing.T) {
	orig, err := os.ReadFile("../testdata/LOR.EXE")
	if err != nil {
		t.Fatalf("read LOR.EXE: %v", err)
	}
	origHdr := int(binary.LittleEndian.Uint16(orig[8:10])) * 16
	origImg := orig[origHdr:]

	fixtures := []string{
		"testdata/LOR_NRV2B.EXE",
		"testdata/LOR_NRV2D.EXE",
		"testdata/LOR_NRV2E.EXE",
		"testdata/LOR_LZMA.EXE",
	}
	for _, path := range fixtures {
		t.Run(filepath.Base(path), func(t *testing.T) {
			packed, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read packed: %v", err)
			}
			if !upx.IsEXE(packed) {
				t.Fatalf("IsEXE returned false for %s", path)
			}
			got, err := upx.Decompress(packed)
			if err != nil {
				t.Fatalf("Decompress failed: %v", err)
			}
			checkEXE(t, got, origImg)
		})
	}
}

func checkEXE(t *testing.T, got, origImg []byte) {
	t.Helper()
	if len(got) < 28 || binary.LittleEndian.Uint16(got[0:2]) != 0x5A4D {
		t.Fatalf("output is not a valid MZ executable (len=%d)", len(got))
	}
	relocCount := binary.LittleEndian.Uint16(got[6:8])
	hdrSize := int(binary.LittleEndian.Uint16(got[8:10])) * 16
	ss := binary.LittleEndian.Uint16(got[14:16])
	sp := binary.LittleEndian.Uint16(got[16:18])
	ip := binary.LittleEndian.Uint16(got[20:22])
	cs := binary.LittleEndian.Uint16(got[22:24])
	if relocCount != 1 || ss != 0x0194 || sp != 0x0200 || ip != 0x0DC0 || cs != 0x0000 {
		t.Fatalf("unexpected MZ fields: relocs=%d ss=%#x sp=%#x cs:ip=%#x:%#x", relocCount, ss, sp, cs, ip)
	}
	relocOff := int(binary.LittleEndian.Uint16(got[24:26]))
	off := binary.LittleEndian.Uint16(got[relocOff : relocOff+2])
	seg := binary.LittleEndian.Uint16(got[relocOff+2 : relocOff+4])
	if off != 0x0005 || seg != 0x00DC {
		t.Fatalf("unexpected reloc0: %#x:%#x", seg, off)
	}
	// Compare image bytes (excluding trailing overlay/zero-padding beyond image end).
	const imgLen = 6976
	if hdrSize+imgLen > len(got) || !bytes.Equal(got[hdrSize:hdrSize+imgLen], origImg[:imgLen]) {
		t.Fatal("unpacked EXE image bytes do not match LOR.EXE")
	}
	const overlayLen = 192
	if !bytes.Equal(got[len(got)-overlayLen:], origImg[len(origImg)-overlayLen:]) {
		t.Fatal("unpacked EXE trailing overlay bytes do not match LOR.EXE")
	}
}

func TestOpenAndRead(t *testing.T) {
	want, err := os.ReadFile("../testdata/D2.COM")
	if err != nil {
		t.Fatalf("read D2.COM: %v", err)
	}
	got, err := upx.Open("testdata/D2_NRV2B.COM")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("Open output mismatch")
	}

	raw, err := os.ReadFile("testdata/D2_NRV2B.COM")
	if err != nil {
		t.Fatalf("read packed: %v", err)
	}
	got, err = upx.Read(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("Read output mismatch")
	}
}

func TestErrors(t *testing.T) {
	if upx.IsEXE(nil) || upx.IsEXE([]byte("not upx")) {
		t.Fatal("IsEXE returned true for invalid data")
	}
	_, err := upx.Decompress([]byte("not upx"))
	if !errors.Is(err, upx.ErrFormat) {
		t.Fatalf("expected ErrFormat, got %v", err)
	}

	raw, err := os.ReadFile("testdata/D2_NRV2B.COM")
	if err != nil {
		t.Fatalf("read packed: %v", err)
	}
	_, err = upx.Decompress(raw[:0x40])
	if !errors.Is(err, upx.ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}

	corrupt := bytes.Clone(raw)
	corrupt[0x50] ^= 0xFF
	_, err = upx.Decompress(corrupt)
	if !errors.Is(err, upx.ErrFormat) {
		t.Fatalf("expected ErrFormat for bad checksum, got %v", err)
	}
}

func TestRegressions(t *testing.T) {
	cases := []struct {
		name                           string
		file                           string
		wantSize                       int
		relocs, minMem, ss, sp, cs, ip uint16
	}{
		{"no relocs with nonzero cs", "testdata/NORELOC_CS.EXE", 8032, 0, 0x0020, 0x0200, 0x0400, 0x0100, 0x0010},
		{"relocations spanning 64 KiB", "testdata/SPAN64K.EXE", 100048, 3, 0x0010, 0x1900, 0x0800, 0x0200, 0x0050},
		{"no-reloc stub with nonzero cs", "testdata/MULTI_NR.EXE", 16240, 50, 0x0005, 0x0400, 0x0200, 0x0010, 0x0004},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := upx.Open(tc.file)
			if err != nil {
				t.Fatalf("Open %s failed: %v", tc.file, err)
			}
			if len(got) != tc.wantSize {
				t.Fatalf("size mismatch: got %d, want %d", len(got), tc.wantSize)
			}
			relocs := binary.LittleEndian.Uint16(got[6:8])
			minMem := binary.LittleEndian.Uint16(got[10:12])
			ss := binary.LittleEndian.Uint16(got[14:16])
			sp := binary.LittleEndian.Uint16(got[16:18])
			ip := binary.LittleEndian.Uint16(got[20:22])
			cs := binary.LittleEndian.Uint16(got[22:24])
			if relocs != tc.relocs || minMem != tc.minMem || ss != tc.ss || sp != tc.sp || cs != tc.cs || ip != tc.ip {
				t.Fatalf(
					"unexpected MZ header: relocs=%d min=%#x ss:sp=%#x:%#x cs:ip=%#x:%#x",
					relocs, minMem, ss, sp, cs, ip,
				)
			}
		})
	}
	checkSpan64KRelocs(t)
}

func checkSpan64KRelocs(t *testing.T) {
	t.Helper()
	got, err := upx.Open("testdata/SPAN64K.EXE")
	if err != nil {
		t.Fatalf("Open SPAN64K.EXE failed: %v", err)
	}
	table := int(binary.LittleEndian.Uint16(got[24:26]))
	want := [][2]uint16{{4, 0}, {4, 0x1100}, {0x7008, 0x1100}}
	for i, exp := range want {
		pos := table + i*4
		off := binary.LittleEndian.Uint16(got[pos : pos+2])
		seg := binary.LittleEndian.Uint16(got[pos+2 : pos+4])
		if off != exp[0] || seg != exp[1] {
			t.Fatalf("reloc %d: got %#x:%#x, want %#x:%#x", i, seg, off, exp[1], exp[0])
		}
	}
}
