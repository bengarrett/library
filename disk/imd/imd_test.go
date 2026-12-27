package imd_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bengarrett/library/disk/imd"
)

func buildIMD(header string, body ...byte) []byte {
	var buf bytes.Buffer
	buf.WriteString(header)
	buf.WriteByte(0x1a)
	buf.Write(body)
	return buf.Bytes()
}

func TestReadHeaderAndComment(t *testing.T) {
	t.Run("standard header with comment", func(t *testing.T) {
		raw := buildIMD("IMD 1.18: 25/08/2008 12:34:56\r\nDisk label\r\nLine two  \r\n")
		hdr, err := imd.ReadHeader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		if hdr.Version != "1.18" {
			t.Fatalf("got version %q, want %q", hdr.Version, "1.18")
		}
		wantTime := time.Date(2008, time.August, 25, 12, 34, 56, 0, time.UTC)
		if !hdr.Created.Equal(wantTime) {
			t.Fatalf("got time %v, want %v", hdr.Created, wantTime)
		}
		wantComment := "Disk label\nLine two"
		if hdr.Comment != wantComment {
			t.Fatalf("got comment %q, want %q", hdr.Comment, wantComment)
		}
		cmt, err := imd.ReadComment(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadComment: %v", err)
		}
		if cmt != wantComment {
			t.Fatalf("ReadComment = %q, want %q", cmt, wantComment)
		}
	})

	t.Run("header without timestamp", func(t *testing.T) {
		raw := buildIMD("IMD 1.16\r\n")
		hdr, err := imd.ReadHeader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		if hdr.Version != "1.16" || !hdr.Created.IsZero() || hdr.Comment != "" {
			t.Fatalf("unexpected header: %+v", hdr)
		}
	})

	t.Run("invalid headers", func(t *testing.T) {
		_, err := imd.ReadHeader(bytes.NewReader([]byte("IM")))
		if !errors.Is(err, imd.ErrTruncated) {
			t.Fatalf("got %v, want ErrTruncated", err)
		}
		_, err = imd.ReadHeader(bytes.NewReader([]byte("NOPE\x1a")))
		if !errors.Is(err, imd.ErrHeader) {
			t.Fatalf("got %v, want ErrHeader", err)
		}
		_, err = imd.ReadHeader(bytes.NewReader([]byte("IMD 1.18")))
		if !errors.Is(err, imd.ErrHeader) {
			t.Fatalf("got %v, want ErrHeader", err)
		}
		_, err = imd.ReadComment(bytes.NewReader([]byte("NOPE\x1a")))
		if !errors.Is(err, imd.ErrHeader) {
			t.Fatalf("got %v, want ErrHeader", err)
		}
	})
}

func TestReadHeaderVariants(t *testing.T) {
	t.Run("space-padded single-digit date", func(t *testing.T) {
		raw := buildIMD("IMD 1.17:  5/10/2008 11:09:53\r\n")
		hdr, err := imd.ReadHeader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		wantTime := time.Date(2008, time.October, 5, 11, 9, 53, 0, time.UTC)
		if hdr.Version != "1.17" || !hdr.Created.Equal(wantTime) {
			t.Fatalf("unexpected header: %+v", hdr)
		}
	})

	t.Run("TD02IMD header", func(t *testing.T) {
		raw := buildIMD("IMD TD 1.5 3.5 LD MFM S-step, 2 sides 18/03/1992 23:54:41\r\nConverted\r\n")
		hdr, err := imd.ReadHeader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		wantTime := time.Date(1992, time.March, 18, 23, 54, 41, 0, time.UTC)
		if hdr.Version != "TD 1.5" || !hdr.Created.Equal(wantTime) || hdr.Comment != "Converted" {
			t.Fatalf("unexpected header: %+v", hdr)
		}
	})
}

func TestDecodeSectorsAndOrder(t *testing.T) {
	// Track 0, head 0, 4 interleaved sectors of 128 bytes (size code 0):
	// order on track: sector 3 (unavailable), sector 1 (raw), sector 4 (compressed deleted), sector 2 (compressed normal).
	var track bytes.Buffer
	track.Write([]byte{3, 0, 0, 4, 0})
	track.Write([]byte{3, 1, 4, 2}) // sector map

	track.WriteByte(0) // sector 3: unavailable

	track.WriteByte(1) // sector 1: raw normal
	rawSec := make([]byte, 128)
	rawSec[0] = 0xde
	rawSec[1] = 0xad
	track.Write(rawSec)

	track.Write([]byte{4, 0x5a}) // sector 4: compressed deleted
	track.Write([]byte{2, 0xe5}) // sector 2: compressed normal

	data := buildIMD("IMD 1.18: 01/02/2020 03:04:05\r\n", track.Bytes()...)
	img, err := imd.Decode(data)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(img) != 512 {
		t.Fatalf("len(img) = %d, want 512", len(img))
	}
	if img[0] != 0xde || img[1] != 0xad {
		t.Fatalf("sector 1 mismatch: %x", img[:4])
	}
	if img[128] != 0xe5 || img[255] != 0xe5 {
		t.Fatalf("sector 2 mismatch: %x %x", img[128], img[255])
	}
	if img[256] != 0x00 || img[383] != 0x00 {
		t.Fatalf("sector 3 mismatch: %x %x", img[256], img[383])
	}
	if img[384] != 0x5a || img[511] != 0x5a {
		t.Fatalf("sector 4 mismatch: %x %x", img[384], img[511])
	}
}

func TestDecodeOptionalMapsAndStatusVariants(t *testing.T) {
	// Head byte has both cylinder map (0x80) and head map (0x40) flags set.
	var track bytes.Buffer
	track.Write([]byte{5, 0, 0x80 | 0x40, 2, 0})
	track.Write([]byte{1, 1}) // sector map
	track.Write([]byte{1, 0}) // cylinder map: second sector sorts first
	track.Write([]byte{0, 1}) // head map

	// First stored sector is cyl 1, head 0: normal with data error (status 5).
	track.WriteByte(5)
	sec1 := bytes.Repeat([]byte{0x11}, 128)
	track.Write(sec1)

	// Second stored sector is cyl 0, head 1: compressed deleted with data error (status 8).
	track.Write([]byte{8, 0x22})

	raw := buildIMD("IMD 1.18\r\n", track.Bytes()...)
	path := filepath.Join(t.TempDir(), "test.imd")
	err := os.WriteFile(path, raw, 0o600)
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	img, err := imd.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(img.Data) != 256 {
		t.Fatalf("len(img.Data) = %d, want 256", len(img.Data))
	}
	if img.Data[0] != 0x22 || img.Data[127] != 0x22 {
		t.Fatalf("first sorted sector mismatch: got %x", img.Data[0])
	}
	if img.Data[128] != 0x11 || img.Data[255] != 0x11 {
		t.Fatalf("second sorted sector mismatch: got %x", img.Data[128])
	}
}

func TestDecodeEmptyAndErrors(t *testing.T) {
	t.Run("no tracks", func(t *testing.T) {
		img, err := imd.Decode(buildIMD("IMD 1.18\r\n"))
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if img != nil {
			t.Fatalf("expected nil image, got %d bytes", len(img))
		}
	})

	t.Run("invalid mode", func(t *testing.T) {
		raw := buildIMD("IMD 1.18\r\n", 9, 0, 0, 0, 0)
		_, err := imd.Decode(raw)
		if !errors.Is(err, imd.ErrInvalid) {
			t.Fatalf("got %v, want ErrInvalid", err)
		}
	})

	t.Run("invalid size code", func(t *testing.T) {
		raw := buildIMD("IMD 1.18\r\n", 3, 0, 0, 0, 0xff)
		_, err := imd.Decode(raw)
		if !errors.Is(err, imd.ErrInvalid) {
			t.Fatalf("got %v, want ErrInvalid", err)
		}
	})

	t.Run("invalid sector status", func(t *testing.T) {
		raw := buildIMD("IMD 1.18\r\n", 3, 0, 0, 1, 0, 1, 9)
		_, err := imd.Decode(raw)
		if !errors.Is(err, imd.ErrInvalid) {
			t.Fatalf("got %v, want ErrInvalid", err)
		}
	})

	t.Run("truncated track and sector", func(t *testing.T) {
		cases := [][]byte{
			buildIMD("IMD 1.18\r\n", 3, 0, 0),
			buildIMD("IMD 1.18\r\n", 3, 0, 0, 2, 0, 1),
			buildIMD("IMD 1.18\r\n", 3, 0, 0, 1, 0, 1),
			buildIMD("IMD 1.18\r\n", 3, 0, 0, 1, 0, 1, 1, 0xaa),
			buildIMD("IMD 1.18\r\n", 3, 0, 0, 1, 0, 1, 2),
		}
		for i, raw := range cases {
			_, err := imd.Decode(raw)
			if !errors.Is(err, imd.ErrTruncated) {
				t.Fatalf("case %d: got %v, want ErrTruncated", i, err)
			}
		}
	})

	t.Run("missing file", func(t *testing.T) {
		_, err := imd.Open(filepath.Join(t.TempDir(), "missing.imd"))
		if err == nil {
			t.Fatal("expected error opening missing file")
		}
	})
}
