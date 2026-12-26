//nolint:funlen
package xpk_test

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/bengarrett/library/xpk"
)

const (
	xpkMagic   = "XPKF"
	xpkHdrSize = 36
	flagLong   = 0x01
	chunkRaw   = 0
	chunkPack  = 1
	chunkEnd   = 15
)

type testChunk struct {
	ctype byte
	data  []byte
	ulen  uint32
}

func buildTestXPK(packer string, flags byte, usize uint32, chunks []testChunk) []byte {
	var body bytes.Buffer
	longHdr := flags&flagLong != 0

	for _, ch := range chunks {
		if longHdr {
			var h [12]byte
			h[0] = ch.ctype
			binary.BigEndian.PutUint32(h[4:8], uint32(min(len(ch.data), math.MaxUint32)))
			binary.BigEndian.PutUint32(h[8:12], ch.ulen)
			body.Write(h[:])
		} else {
			var h [8]byte
			h[0] = ch.ctype
			binary.BigEndian.PutUint16(h[4:6], uint16(min(len(ch.data), math.MaxUint16)))
			binary.BigEndian.PutUint16(h[6:8], uint16(min(ch.ulen, math.MaxUint16)))
			body.Write(h[:])
		}
		body.Write(ch.data)
		// Pad chunk payload to a 4-byte boundary.
		if pad := (4 - len(ch.data)%4) % 4; pad > 0 {
			body.Write(make([]byte, pad))
		}
	}

	bodyBytes := body.Bytes()
	var hdr [xpkHdrSize]byte
	copy(hdr[0:4], xpkMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(min(len(bodyBytes), math.MaxUint32)))
	copy(hdr[8:12], packer)
	binary.BigEndian.PutUint32(hdr[12:16], usize)
	hdr[32] = flags

	out := make([]byte, 0, xpkHdrSize+len(bodyBytes))
	out = append(out, hdr[:]...)
	out = append(out, bodyBytes...)
	return out
}

func zlibCompress(t *testing.T, src []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, err := zw.Write(src)
	if err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	err = zw.Close()
	if err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	return buf.Bytes()
}

func TestNoneShortHeader(t *testing.T) {
	t.Parallel()
	want := []byte("hello xpk uncompressed!")
	wantLen := uint32(min(len(want), math.MaxUint32))
	archive := buildTestXPK("NONE", 0, wantLen, []testChunk{
		{ctype: chunkRaw, data: want, ulen: wantLen},
		{ctype: chunkEnd, data: nil, ulen: 0},
	})

	xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	rc, err := xr.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestGzipLongHeader(t *testing.T) {
	t.Parallel()
	part1 := []byte("first chunk compressed with zlib; ")
	part2 := []byte("second chunk raw.")
	want := append(append([]byte{}, part1...), part2...)

	compressed := zlibCompress(t, part1)
	wantLen := uint32(min(len(want), math.MaxUint32))
	part1Len := uint32(min(len(part1), math.MaxUint32))
	part2Len := uint32(min(len(part2), math.MaxUint32))
	archive := buildTestXPK("GZIP", flagLong, wantLen, []testChunk{
		{ctype: chunkPack, data: compressed, ulen: part1Len},
		{ctype: chunkRaw, data: part2, ulen: part2Len},
		{ctype: chunkEnd, data: nil, ulen: 0},
	})

	xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	if xr.Packer != "GZIP" {
		t.Fatalf("packer = %q, want GZIP", xr.Packer)
	}

	rc, err := xr.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestBzip2(t *testing.T) {
	t.Parallel()
	want := []byte("hello xpk bzip2!")
	packed := []byte{
		0x42, 0x5a, 0x68, 0x31, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x65, 0x7e,
		0x42, 0xb7, 0x00, 0x00, 0x03, 0x19, 0x80, 0x60, 0x00, 0x10, 0x00, 0x12,
		0x6c, 0xc0, 0x50, 0x20, 0x00, 0x22, 0x98, 0xd0, 0x0d, 0x08, 0x06, 0x80,
		0x26, 0xc6, 0x0a, 0x82, 0x2f, 0x7d, 0xa6, 0x8f, 0x0b, 0xb9, 0x22, 0x9c,
		0x28, 0x48, 0x32, 0xbf, 0x21, 0x5b, 0x80,
	}
	wantLen := uint32(min(len(want), math.MaxUint32))
	archive := buildTestXPK("BZP2", 0, wantLen, []testChunk{
		{ctype: chunkPack, data: packed, ulen: wantLen},
		{ctype: chunkEnd, data: nil, ulen: 0},
	})

	xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	if xr.Packer != xpk.PackerBzip2 {
		t.Fatalf("packer = %q, want BZP2", xr.Packer)
	}

	rc, err := xr.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()

	t.Run("too short", func(t *testing.T) {
		t.Parallel()
		data := []byte("XPKF")
		_, err := xpk.NewReader(bytes.NewReader(data), int64(len(data)))
		if !errors.Is(err, xpk.ErrFormat) {
			t.Errorf("got %v, want %v", err, xpk.ErrFormat)
		}
	})

	t.Run("bad magic", func(t *testing.T) {
		t.Parallel()
		data := make([]byte, xpkHdrSize)
		copy(data[0:4], "NOPE")
		_, err := xpk.NewReader(bytes.NewReader(data), int64(len(data)))
		if !errors.Is(err, xpk.ErrFormat) {
			t.Errorf("got %v, want %v", err, xpk.ErrFormat)
		}
	})

	t.Run("unsupported packer", func(t *testing.T) {
		t.Parallel()
		archive := buildTestXPK("NUKE", 0, 0, nil)
		xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		_, err = xr.Open()
		if !errors.Is(err, xpk.ErrPacker) {
			t.Errorf("got %v, want %v", err, xpk.ErrPacker)
		}
	})

	t.Run("unknown chunk type", func(t *testing.T) {
		t.Parallel()
		archive := buildTestXPK("NONE", 0, 0, []testChunk{
			{ctype: 9, data: []byte("bad"), ulen: 3},
		})
		xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		_, err = xr.Open()
		if !errors.Is(err, xpk.ErrCorrupt) {
			t.Errorf("got %v, want %v", err, xpk.ErrCorrupt)
		}
	})

	t.Run("corrupt zlib", func(t *testing.T) {
		t.Parallel()
		archive := buildTestXPK("GZIP", 0, 4, []testChunk{
			{ctype: chunkPack, data: []byte{0x00, 0x01, 0x02, 0x03}, ulen: 4},
		})
		xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		_, err = xr.Open()
		if !errors.Is(err, xpk.ErrCorrupt) {
			t.Errorf("got %v, want %v", err, xpk.ErrCorrupt)
		}
	})

	t.Run("corrupt bzip2", func(t *testing.T) {
		t.Parallel()
		archive := buildTestXPK("BZP2", 0, 4, []testChunk{
			{ctype: chunkPack, data: []byte{0x00, 0x01, 0x02, 0x03}, ulen: 4},
		})
		xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		_, err = xr.Open()
		if !errors.Is(err, xpk.ErrCorrupt) {
			t.Errorf("got %v, want %v", err, xpk.ErrCorrupt)
		}
	})

	t.Run("truncated chunk payload", func(t *testing.T) {
		t.Parallel()
		archive := buildTestXPK("NONE", 0, 10, []testChunk{
			{ctype: chunkRaw, data: []byte("short"), ulen: 10},
		})
		// Drop the last byte of payload/padding and claim a larger length in the header.
		binary.BigEndian.PutUint16(archive[xpkHdrSize+4:xpkHdrSize+6], 99)
		xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			t.Fatalf("NewReader: %v", err)
		}
		_, err = xr.Open()
		if !errors.Is(err, xpk.ErrCorrupt) {
			t.Errorf("got %v, want %v", err, xpk.ErrCorrupt)
		}
	})
}
