package td0_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/bengarrett/library/disk/td0"
)

func buildHeader(sig string, stepping byte) []byte {
	hdr := make([]byte, 12)
	copy(hdr[0:2], sig)
	hdr[4] = 0x14
	hdr[6] = 1
	hdr[7] = stepping
	hdr[9] = 2
	return hdr
}

func buildComment(text string) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(min(len(text), math.MaxUint16)))
	// Year offset 124 (2024), month 0 (January), day 2, 03:04:05 UTC.
	buf.Write([]byte{124, 0, 2, 3, 4, 5})
	buf.WriteString(text)
	return buf.Bytes()
}

func writeSector(buf *bytes.Buffer, num, sizeCode, flags byte, payload []byte) {
	buf.Write([]byte{0, 0, num, sizeCode, flags, 0})
	if flags&0x30 != 0 {
		return
	}
	_ = binary.Write(buf, binary.LittleEndian, uint16(min(len(payload), math.MaxUint16)))
	buf.Write(payload)
}

func TestReadHeader(t *testing.T) {
	t.Run("advanced", func(t *testing.T) {
		raw := []byte{'t', 'd', 0, 1, 0x14, 0, 1, 0, 0, 2, 0, 0}
		hdr, err := td0.ReadHeader(raw)
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		if !hdr.Advanced || hdr.Signature != "td" || hdr.Version != 0x14 || hdr.Sides != 2 {
			t.Fatalf("unexpected header: %+v", hdr)
		}
	})

	t.Run("truncated", func(t *testing.T) {
		_, err := td0.ReadHeader([]byte{'T', 'D'})
		if !errors.Is(err, td0.ErrTruncated) {
			t.Fatalf("got %v, want ErrTruncated", err)
		}
	})

	t.Run("bad signature", func(t *testing.T) {
		raw := buildHeader("XX", 0)
		_, err := td0.ReadHeader(raw)
		if !errors.Is(err, td0.ErrHeader) {
			t.Fatalf("got %v, want ErrHeader", err)
		}
	})
}

func TestReadComment(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(buildHeader("TD", 0x80))
		buf.Write(buildComment("line one\x00line two  "))

		cmt, ok, err := td0.ReadComment(buf.Bytes())
		if err != nil {
			t.Fatalf("ReadComment: %v", err)
		}
		if !ok {
			t.Fatal("expected comment to be present")
		}
		if cmt.Text != "line one\nline two" {
			t.Fatalf("got text %q, want %q", cmt.Text, "line one\nline two")
		}
		wantTime := time.Date(2024, time.January, 2, 3, 4, 5, 0, time.UTC)
		if !cmt.Time.Equal(wantTime) {
			t.Fatalf("got time %v, want %v", cmt.Time, wantTime)
		}
	})

	t.Run("absent", func(t *testing.T) {
		raw := buildHeader("TD", 0)
		_, ok, err := td0.ReadComment(raw)
		if err != nil {
			t.Fatalf("ReadComment: %v", err)
		}
		if ok {
			t.Fatal("expected no comment")
		}
	})

	t.Run("truncated", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(buildHeader("TD", 0x80))
		buf.Write([]byte{0, 0, 10, 0})

		_, _, err := td0.ReadComment(buf.Bytes())
		if !errors.Is(err, td0.ErrTruncated) {
			t.Fatalf("got %v, want ErrTruncated", err)
		}
	})
}

func TestDecodeNormal(t *testing.T) {
	// Minimal uncompressed TD0 with 1 track, 1 sector (128 bytes, repeatMode).
	var buf bytes.Buffer
	buf.Write(buildHeader("TD", 0))
	buf.Write([]byte{1, 0, 0, 0})
	writeSector(&buf, 1, 0, 0, []byte{1, 64, 0, 0xaa, 0x55})
	buf.Write([]byte{0xff, 0, 0, 0})

	img, err := td0.Decode(buf.Bytes())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(img) != 128 {
		t.Fatalf("len(img) = %d, want 128", len(img))
	}
	if img[0] != 0xaa || img[1] != 0x55 || img[126] != 0xaa || img[127] != 0x55 {
		t.Fatalf("unexpected pattern: %x", img[:4])
	}
}

func TestDecodeModes(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(buildHeader("TD", 0x80))
	buf.Write(buildComment("test"))
	// Track with 3 sectors stored out of order: sec 2 (empty), sec 1 (raw), sec 3 (RLE).
	buf.Write([]byte{3, 0, 0, 0})
	writeSector(&buf, 2, 0, 0x30, nil)

	rawPayload := make([]byte, 129)
	rawPayload[0] = 0
	rawPayload[1] = 0x11
	rawPayload[2] = 0x22
	writeSector(&buf, 1, 0, 0, rawPayload)

	// RLE: literal 2 bytes (0xde, 0xad), then pattern kind=1 (2 bytes) repeated 3 times (0xbe, 0xef).
	rlePayload := []byte{
		2,
		0, 2, 0xde, 0xad,
		1, 3, 0xbe, 0xef,
	}
	writeSector(&buf, 3, 0, 0, rlePayload)
	buf.Write([]byte{0xff, 0, 0, 0})

	img, err := td0.Decode(buf.Bytes())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(img) != 384 {
		t.Fatalf("len(img) = %d, want 384", len(img))
	}
	if img[0] != 0x11 || img[1] != 0x22 {
		t.Fatalf("raw sector mismatch: %x", img[:4])
	}
	if img[128] != 0 || img[255] != 0 {
		t.Fatalf("empty sector should be zeroed")
	}
	wantRLE := []byte{0xde, 0xad, 0xbe, 0xef, 0xbe, 0xef, 0xbe, 0xef}
	if !bytes.Equal(img[256:264], wantRLE) {
		t.Fatalf("RLE sector mismatch: got %x, want %x", img[256:264], wantRLE)
	}
}

func TestDecodeErrors(t *testing.T) {
	t.Run("unsupported encoding", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(buildHeader("TD", 0))
		buf.Write([]byte{1, 0, 0, 0})
		writeSector(&buf, 1, 0, 0, []byte{9, 0})
		buf.Write([]byte{0xff, 0, 0, 0})

		_, err := td0.Decode(buf.Bytes())
		if !errors.Is(err, td0.ErrEncoding) {
			t.Fatalf("got %v, want ErrEncoding", err)
		}
	})

	t.Run("invalid size code", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(buildHeader("TD", 0))
		buf.Write([]byte{1, 0, 0, 0})
		writeSector(&buf, 1, 9, 0, []byte{0})
		buf.Write([]byte{0xff, 0, 0, 0})

		_, err := td0.Decode(buf.Bytes())
		if !errors.Is(err, td0.ErrTruncated) {
			t.Fatalf("got %v, want ErrTruncated", err)
		}
	})
}
