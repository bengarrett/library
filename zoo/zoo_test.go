package zoo_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/zoo"
	"github.com/nalgeon/be"
)

const (
	testdata = "../testdata"
	testZOO  = "TEST.ZOO"
)

func TestOpenReader(t *testing.T) {
	t.Parallel()

	r, err := zoo.OpenReader(filepath.Join(testdata, testZOO))
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, len(r.Files), 3)

	methods := []zoo.Method{zoo.MethodStored, zoo.MethodLZW, zoo.MethodLZH}
	for i, entry := range r.Files {
		be.Equal(t, entry.Compression, methods[i])

		rc, oErr := entry.Open()
		be.Err(t, oErr, nil)
		got, rErr := io.ReadAll(rc)
		_ = rc.Close()
		be.Err(t, rErr, nil)
		be.Equal(t, int64(len(got)), int64(entry.Size))

		want, fErr := os.ReadFile(filepath.Join(testdata, entry.Name))
		be.Err(t, fErr, nil)
		be.Equal(t, got, want)
	}
}

func TestExtractAll(t *testing.T) {
	t.Parallel()

	r, err := zoo.OpenReader(filepath.Join(testdata, testZOO))
	be.Err(t, err, nil)
	defer r.Close()

	dest := t.TempDir()
	err = r.ExtractAll(dest)
	be.Err(t, err, nil)

	for _, entry := range r.Files {
		st, sErr := os.Stat(filepath.Join(dest, entry.Name))
		be.Err(t, sErr, nil)
		be.Equal(t, st.Size(), int64(entry.Size))
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()

	_, err := zoo.NewReader(bytes.NewReader([]byte("not a zoo")), 9)
	be.Err(t, err, zoo.ErrFormat)

	// Corrupt a byte in TESTDAT1.TXT (stored) to trigger ErrCRCMismatch.
	raw, err := os.ReadFile(filepath.Join(testdata, testZOO))
	be.Err(t, err, nil)
	raw[120] ^= 0xFF

	r, err := zoo.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)
	_, err = r.Files[0].Open()
	be.Err(t, err, zoo.ErrCRC)
}

func TestExtractTargets(t *testing.T) {
	t.Parallel()

	r, err := zoo.OpenReader(filepath.Join(testdata, testZOO))
	be.Err(t, err, nil)
	defer r.Close()

	dest := t.TempDir()
	err = r.ExtractAll(dest, "testdat2.txt")
	be.Err(t, err, nil)

	entries, err := os.ReadDir(dest)
	be.Err(t, err, nil)
	be.Equal(t, len(entries), 1)
	be.Equal(t, entries[0].Name(), "TESTDAT2.TXT")
}

func TestCRC16(t *testing.T) {
	t.Parallel()

	be.Equal(t, zoo.CRC16(nil), uint16(0))
	be.Equal(t, zoo.CRC16([]byte("123456789")), uint16(0xBB3D))
}
