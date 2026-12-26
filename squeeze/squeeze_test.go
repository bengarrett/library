package squeeze_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bengarrett/library/squeeze"
	"github.com/nalgeon/be"
)

// buildRawSqueezed builds a tiny Huffman + RLE90 stream that decodes to "AAA\x90B".
func buildRawSqueezed() []byte {
	nodes := [][2]int16{
		{1, 2},
		{-(int16('A') + 1), -(int16(0x90) + 1)},
		{3, 4},
		{-(int16(0x03) + 1), -(int16(0x00) + 1)},
		{-(int16('B') + 1), -(256 + 1)},
	}

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, int16(5))
	for _, n := range nodes {
		_ = binary.Write(&out, binary.LittleEndian, n[0])
		_ = binary.Write(&out, binary.LittleEndian, n[1])
	}

	// Encoded symbols: 'A', RLE(3), literal 0x90, 'B', end-of-file.
	bits := []byte{
		0, 0,
		0, 1,
		1, 0, 0,
		0, 1,
		1, 0, 1,
		1, 1, 0,
		1, 1, 1,
	}

	var cur byte
	var pos uint
	for _, bit := range bits {
		cur |= bit << pos
		pos++
		if pos == 8 {
			out.WriteByte(cur)
			cur = 0
			pos = 0
		}
	}
	if pos > 0 {
		out.WriteByte(cur)
	}

	return out.Bytes()
}

func buildSQFile(name string, want, raw []byte) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x76, 0xFF})
	_ = binary.Write(&out, binary.LittleEndian, squeeze.Checksum(want))
	out.WriteString(name)
	out.WriteByte(0)
	out.Write(raw)
	return out.Bytes()
}

func TestRead(t *testing.T) {
	t.Parallel()

	want := []byte("AAA\x90B")
	got, err := squeeze.Read(bytes.NewReader(buildRawSqueezed()))
	be.Err(t, err, nil)
	be.Equal(t, got, want)
}

func TestReadARC(t *testing.T) {
	t.Parallel()

	const arcHeaderLen = 29
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "ARC_SQUE.ARC"))
	be.Err(t, err, nil)

	got, err := squeeze.Read(bytes.NewReader(raw[arcHeaderLen:]))
	be.Err(t, err, nil)

	want, err := os.ReadFile(filepath.Join("..", "testdata", "TESTDAT2.TXT"))
	be.Err(t, err, nil)
	be.Equal(t, got, want)
}

func TestNewReader(t *testing.T) {
	t.Parallel()

	want := []byte("AAA\x90B")
	sq := buildSQFile("HELLO.TXT", want, buildRawSqueezed())

	r, err := squeeze.NewReader(bytes.NewReader(sq))
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, r.Name, "HELLO.TXT")
	be.Equal(t, r.Checksum, squeeze.Checksum(want))

	got, err := io.ReadAll(r)
	be.Err(t, err, nil)
	be.Equal(t, got, want)
}

func TestNewReaderFile(t *testing.T) {
	t.Parallel()

	f, err := os.Open(filepath.Join("..", "testdata", "TESTDAT2.TQT"))
	be.Err(t, err, nil)
	defer f.Close()

	r, err := squeeze.NewReader(f)
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, r.Name, "TESTDAT2.TXT")

	got, err := io.ReadAll(r)
	be.Err(t, err, nil)

	want, err := os.ReadFile(filepath.Join("..", "testdata", "TESTDAT2.TXT"))
	be.Err(t, err, nil)
	be.Equal(t, got, want)
}

func TestErrors(t *testing.T) {
	t.Parallel()

	_, err := squeeze.NewReader(bytes.NewReader([]byte{0x00, 0x00}))
	be.Err(t, err, squeeze.ErrFormat)

	badChecksum := buildSQFile("BAD.TXT", []byte("WRONG"), buildRawSqueezed())
	_, err = squeeze.NewReader(bytes.NewReader(badChecksum))
	be.Err(t, err, squeeze.ErrChecksum)

	var badCount bytes.Buffer
	_ = binary.Write(&badCount, binary.LittleEndian, int16(300))
	_, err = squeeze.Read(&badCount)
	be.Err(t, err, squeeze.ErrTree)
}

func TestTimestampExtension(t *testing.T) {
	t.Parallel()

	want := []byte("AAA\x90B")
	// 1986-07-15 12:30:20 local time in MS-DOS packed date/time format.
	const (
		sig   = uint16(0xFF77)
		date  = uint16(((1986 - 1980) << 9) | (7 << 5) | 15)
		clock = uint16((12 << 11) | (30 << 5) | (20 / 2))
	)
	wantTime := time.Date(1986, time.July, 15, 12, 30, 20, 0, time.Local)

	sq := buildSQFile("DATED.TXT", want, buildRawSqueezed())
	var ext [8]byte
	binary.LittleEndian.PutUint16(ext[0:2], sig)
	binary.LittleEndian.PutUint16(ext[2:4], date)
	binary.LittleEndian.PutUint16(ext[4:6], clock)
	sum := sig
	sum += date
	sum += clock
	binary.LittleEndian.PutUint16(ext[6:8], sum)

	r, err := squeeze.NewReader(bytes.NewReader(append(append([]byte{}, sq...), ext[:]...)))
	be.Err(t, err, nil)
	be.Equal(t, r.Modified.Equal(wantTime), true)

	// Bad checksum must be ignored (zero time, no error).
	ext[6] ^= 0xFF
	r, err = squeeze.NewReader(bytes.NewReader(append(append([]byte{}, sq...), ext[:]...)))
	be.Err(t, err, nil)
	be.Equal(t, r.Modified.IsZero(), true)
}
