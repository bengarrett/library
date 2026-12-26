package lbr_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/lbr"
	"github.com/nalgeon/be"
)

const (
	testdata = "../testdata"
	testLBR  = "TEST.LBR"
)

func TestReader(t *testing.T) {
	t.Parallel()

	r, err := lbr.OpenReader(filepath.Join(testdata, testLBR))
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, len(r.Files), 3)

	expected := map[string]struct {
		size int64
		crc  uint16
	}{
		"TESTDAT1.TXT": {2009, 0xF7D5},
		"TESTDAT2.TXT": {469, 0xD003},
		"TESTDAT3.TXT": {81410, 0x617F},
	}

	for _, entry := range r.Files {
		exp, ok := expected[entry.Name]
		be.True(t, ok)
		be.Equal(t, entry.Size, exp.size)
		be.Equal(t, entry.CRC, exp.crc)

		rc, oErr := entry.Open()
		be.Err(t, oErr, nil)
		data, rErr := io.ReadAll(rc)
		_ = rc.Close()
		be.Err(t, rErr, nil)
		be.Equal(t, int64(len(data)), exp.size)

		orig, fErr := os.ReadFile(filepath.Join(testdata, entry.Name))
		be.Err(t, fErr, nil)
		be.Equal(t, data, orig)
	}
}

func TestExtractAll(t *testing.T) {
	t.Parallel()

	r, err := lbr.OpenReader(filepath.Join(testdata, testLBR))
	be.Err(t, err, nil)
	defer r.Close()

	dest := t.TempDir()
	err = r.ExtractAll(dest)
	be.Err(t, err, nil)

	for _, entry := range r.Files {
		st, sErr := os.Stat(filepath.Join(dest, entry.Name))
		be.Err(t, sErr, nil)
		be.Equal(t, st.Size(), entry.Size)
	}
}

func TestExtractTarget(t *testing.T) {
	t.Parallel()

	r, err := lbr.OpenReader(filepath.Join(testdata, testLBR))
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

func TestErrors(t *testing.T) {
	t.Parallel()

	// Too small to be a valid LBR archive.
	_, err := lbr.NewReader(bytes.NewReader([]byte{0x00}), 1)
	be.Err(t, err, lbr.ErrFormat)

	// Invalid root status byte.
	badRoot := make([]byte, 128)
	badRoot[0] = 0xFF
	_, err = lbr.NewReader(bytes.NewReader(badRoot), int64(len(badRoot)))
	be.Err(t, err, lbr.ErrFormat)

	// Valid root sector with no active entries.
	emptyDir := make([]byte, 128)
	emptyDir[14] = 1
	emptyDir[32] = 0xFF
	_, err = lbr.NewReader(bytes.NewReader(emptyDir), int64(len(emptyDir)))
	be.Err(t, err, lbr.ErrFormat)

	// Corrupt the first byte of the first file's payload to trigger ErrCRCMismatch.
	raw, err := os.ReadFile(filepath.Join(testdata, testLBR))
	be.Err(t, err, nil)
	raw[128] ^= 0xFF

	r, err := lbr.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)
	_, err = r.Files[0].Open()
	be.Err(t, err, lbr.ErrCRC)
}

func TestCRC16(t *testing.T) {
	t.Parallel()

	be.Equal(t, lbr.CRC16(nil), uint16(0))
	be.Equal(t, lbr.CRC16([]byte("123456789")), uint16(0x31C3))
}
