package dwc_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/dwc"
	"github.com/nalgeon/be"
)

func TestOpenReader(t *testing.T) {
	t.Parallel()

	rc, err := dwc.OpenReader("../testdata/DWC495.DWC")
	be.Err(t, err, nil)
	defer rc.Close()

	be.Equal(t, len(rc.File), 3)

	wantFiles := []string{"TESTDAT1.TXT", "TESTDAT2.TXT", "TESTDAT3.TXT"}
	for i, name := range wantFiles {
		f := rc.File[i]
		be.Equal(t, f.Name, name)
		be.Equal(t, f.Method, dwc.Shrunk)

		want, err := os.ReadFile(filepath.Join("..", "testdata", name))
		be.Err(t, err, nil)
		be.Equal(t, int(f.Size), len(want))

		fr, err := f.Open()
		be.Err(t, err, nil)
		got, err := io.ReadAll(fr)
		be.Err(t, err, nil)
		be.Err(t, fr.Close(), nil)

		be.Equal(t, got, want)
	}
}

func TestExtract(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../testdata/DWC495.DWC")
	be.Err(t, err, nil)

	dst := t.TempDir()
	r, err := dwc.NewReader(bytes.NewReader(data), int64(len(data)))
	be.Err(t, err, nil)
	err = r.ExtractAll(dst)
	be.Err(t, err, nil)

	for _, name := range []string{"TESTDAT1.TXT", "TESTDAT2.TXT", "TESTDAT3.TXT"} {
		want, err := os.ReadFile(filepath.Join("..", "testdata", name))
		be.Err(t, err, nil)
		got, err := os.ReadFile(filepath.Join(dst, name))
		be.Err(t, err, nil)
		be.Equal(t, got, want)
	}
}

func toUint32(t *testing.T, n int) uint32 {
	t.Helper()
	if n < 0 || n > math.MaxUint32 {
		t.Fatalf("length %d overflows uint32", n)
		return 0
	}
	return uint32(n)
}

func buildSyntheticDWC(t *testing.T, name string, method byte, payload []byte, uncompSize uint32, crc uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.Write(payload)

	var entry [34]byte
	copy(entry[0:13], name)
	binary.LittleEndian.PutUint32(entry[13:17], uncompSize)
	binary.LittleEndian.PutUint32(entry[17:21], 1700000000)
	binary.LittleEndian.PutUint32(entry[21:25], toUint32(t, len(payload)))
	binary.LittleEndian.PutUint32(entry[25:29], 0)
	entry[29] = method
	binary.LittleEndian.PutUint16(entry[32:34], crc)
	buf.Write(entry[:])

	var trailer [27]byte
	binary.LittleEndian.PutUint16(trailer[0:2], 27)
	binary.LittleEndian.PutUint16(trailer[2:4], 34)
	binary.LittleEndian.PutUint32(trailer[16:20], 1700000000)
	binary.LittleEndian.PutUint32(trailer[20:24], 1)
	copy(trailer[24:27], "DWC")
	buf.Write(trailer[:])

	return buf.Bytes()
}

func TestStored(t *testing.T) {
	t.Parallel()

	payload := []byte("hello stored dwc world")
	raw := buildSyntheticDWC(t, "HELLO.TXT", byte(dwc.Stored), payload, toUint32(t, len(payload)), dwc.CRC16(payload))

	r, err := dwc.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)
	be.Equal(t, len(r.File), 1)
	be.Equal(t, r.File[0].Name, "HELLO.TXT")
	be.Equal(t, r.File[0].Method, dwc.Stored)

	rc, err := r.File[0].Open()
	be.Err(t, err, nil)
	got, err := io.ReadAll(rc)
	be.Err(t, err, nil)
	be.Err(t, rc.Close(), nil)
	be.Equal(t, string(got), string(payload))
}

func TestErrors(t *testing.T) {
	t.Parallel()

	t.Run("too short", func(t *testing.T) {
		t.Parallel()
		_, err := dwc.NewReader(bytes.NewReader([]byte("DWC")), 3)
		be.Err(t, err, dwc.ErrFormat)
	})

	t.Run("bad magic", func(t *testing.T) {
		t.Parallel()
		b := make([]byte, 32)
		_, err := dwc.NewReader(bytes.NewReader(b), int64(len(b)))
		be.Err(t, err, dwc.ErrFormat)
	})

	t.Run("crc mismatch", func(t *testing.T) {
		t.Parallel()
		payload := []byte("corrupt crc test")
		badCRC := dwc.CRC16(payload) ^ 0xFFFF
		raw := buildSyntheticDWC(t, "BAD.TXT", byte(dwc.Stored), payload, toUint32(t, len(payload)), badCRC)
		r, err := dwc.NewReader(bytes.NewReader(raw), int64(len(raw)))
		be.Err(t, err, nil)
		_, err = r.File[0].Open()
		be.Err(t, err, dwc.ErrCRC)
	})

	t.Run("unsupported method", func(t *testing.T) {
		t.Parallel()
		payload := []byte("unknown method")
		raw := buildSyntheticDWC(t, "UNK.TXT", 9, payload, toUint32(t, len(payload)), dwc.CRC16(payload))
		r, err := dwc.NewReader(bytes.NewReader(raw), int64(len(raw)))
		be.Err(t, err, nil)
		_, err = r.File[0].Open()
		be.Err(t, err, dwc.ErrMethod)
	})

	t.Run("corrupt shrunk", func(t *testing.T) {
		t.Parallel()
		payload := []byte{0xFF, 0xFF, 0xFF, 0xFF}
		raw := buildSyntheticDWC(t, "CORRUPT.TXT", byte(dwc.Shrunk), payload, 100, dwc.CRC16(payload))
		r, err := dwc.NewReader(bytes.NewReader(raw), int64(len(raw)))
		be.Err(t, err, nil)
		_, err = r.File[0].Open()
		be.Err(t, err, dwc.ErrCorrupt)
	})

	t.Run("stored size mismatch", func(t *testing.T) {
		t.Parallel()
		payload := []byte("short")
		raw := buildSyntheticDWC(t, "MISMATCH.TXT", byte(dwc.Stored), payload, 999, dwc.CRC16(payload))
		r, err := dwc.NewReader(bytes.NewReader(raw), int64(len(raw)))
		be.Err(t, err, nil)
		_, err = r.File[0].Open()
		be.Err(t, err, dwc.ErrCorrupt)
	})
}

func toByte(t *testing.T, n int) byte {
	t.Helper()
	if n < 0 || n > math.MaxUint8 {
		t.Fatalf("length %d overflows byte", n)
		return 0
	}
	return byte(n)
}

func TestMetadata(t *testing.T) {
	t.Parallel()

	payload := []byte("nested file")
	comment := []byte("file note\x00")
	dirPath := []byte("sub\\dir\x00")

	var buf bytes.Buffer
	buf.Write(payload)
	buf.Write(comment)
	buf.Write(dirPath)

	var entry [34]byte
	copy(entry[0:13], "NESTED.TXT")
	binary.LittleEndian.PutUint32(entry[13:17], toUint32(t, len(payload)))
	binary.LittleEndian.PutUint32(entry[17:21], 1700000000)
	binary.LittleEndian.PutUint32(entry[21:25], toUint32(t, len(payload)))
	binary.LittleEndian.PutUint32(entry[25:29], 0)
	entry[29] = byte(dwc.Stored)
	entry[30] = toByte(t, len(comment))
	entry[31] = toByte(t, len(dirPath))
	binary.LittleEndian.PutUint16(entry[32:34], dwc.CRC16(payload))
	buf.Write(entry[:])

	var trailer [27]byte
	binary.LittleEndian.PutUint16(trailer[0:2], 27)
	binary.LittleEndian.PutUint16(trailer[2:4], 34)
	binary.LittleEndian.PutUint32(trailer[16:20], 1700000000)
	binary.LittleEndian.PutUint32(trailer[20:24], 1)
	copy(trailer[24:27], "DWC")
	buf.Write(trailer[:])

	raw := buf.Bytes()
	r, err := dwc.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)
	be.Equal(t, len(r.File), 1)
	be.Equal(t, r.File[0].Comment, "file note")
	be.Equal(t, r.File[0].Path, `sub\dir`)

	dst := t.TempDir()
	err = r.ExtractAll(dst)
	be.Err(t, err, nil)
	got, err := os.ReadFile(filepath.Join(dst, "sub", "dir", "NESTED.TXT"))
	be.Err(t, err, nil)
	be.Equal(t, string(got), string(payload))
}

func TestPathTraversal(t *testing.T) {
	t.Parallel()

	payload := []byte("nested file")
	raw := buildSyntheticDWC(t, "../../EVIL", byte(dwc.Stored), payload, toUint32(t, len(payload)), dwc.CRC16(payload))
	dst := t.TempDir()
	r, err := dwc.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)
	err = r.ExtractAll(dst)
	be.Err(t, err, nil)
	entries, err := os.ReadDir(dst)
	be.Err(t, err, nil)
	be.Equal(t, len(entries), 0)
}
