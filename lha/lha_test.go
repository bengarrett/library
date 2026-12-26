package lha_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/lha"
	"github.com/nalgeon/be"
)

const testdata = "../testdata"

func TestMethods(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		file   string
		method lha.Method
	}{
		{"LH0", "LH0.LZH", lha.LH0},
		{"LH1", "LH113.LZH", lha.LH1},
		{"LH4", "LH4.LZH", lha.LH4},
		{"LH5", "LH5.LZH", lha.LH5},
		{"LH6", "LH6.LZH", lha.LH6},
		{"LH7", "LH7.LZH", lha.LH7},
		{"LZ5", "LZ5.LZH", lha.LZ5},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r, err := lha.OpenReader(filepath.Join(testdata, tc.file))
			be.Err(t, err, nil)
			defer r.Close()

			be.True(t, len(r.Files) > 0)
			be.Equal(t, r.Files[0].Compression, tc.method)

			dest := t.TempDir()
			err = r.ExtractAll(dest)
			be.Err(t, err, nil)

			for _, entry := range r.Files {
				rc, oErr := entry.Open()
				be.Err(t, oErr, nil)
				got, rErr := io.ReadAll(rc)
				_ = rc.Close()
				be.Err(t, rErr, nil)
				be.Equal(t, int64(len(got)), int64(entry.Size))

				st, sErr := os.Stat(filepath.Join(dest, filepath.Base(entry.Name)))
				be.Err(t, sErr, nil)
				be.Equal(t, st.Size(), int64(entry.Size))
			}
		})
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()

	_, err := lha.NewReader(bytes.NewReader([]byte("not an lha")), 10)
	be.Err(t, err, lha.ErrFormat)

	_, err = lha.NewReader(bytes.NewReader([]byte{0x00}), 1)
	be.Err(t, err, lha.ErrFormat)

	// Corrupt a byte in LH0.LZH's first file payload to trigger ErrCRCMismatch.
	raw, err := os.ReadFile(filepath.Join(testdata, "LH0.LZH"))
	be.Err(t, err, nil)
	raw[100] ^= 0xFF

	r, err := lha.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)
	_, err = r.Files[0].Open()
	be.Err(t, err, lha.ErrCRC)
}

func TestExtractTargets(t *testing.T) {
	t.Parallel()

	r, err := lha.OpenReader(filepath.Join(testdata, "LH0.LZH"))
	be.Err(t, err, nil)
	defer r.Close()

	dest := t.TempDir()
	err = r.ExtractAll(dest, r.Files[0].Name)
	be.Err(t, err, nil)

	entries, err := os.ReadDir(dest)
	be.Err(t, err, nil)
	be.Equal(t, len(entries), 1)
	be.Equal(t, entries[0].Name(), filepath.Base(r.Files[0].Name))
}

func TestCRC16(t *testing.T) {
	t.Parallel()

	be.Equal(t, lha.CRC16(nil), uint16(0))
	be.Equal(t, lha.CRC16([]byte("123456789")), uint16(0xBB3D))
}
