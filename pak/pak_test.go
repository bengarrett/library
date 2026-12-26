package pak_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/arc"
	"github.com/bengarrett/library/pak"
	"github.com/nalgeon/be"
)

const (
	testdata = "../testdata"
	testPAK  = "PAK100.PAK"
	testPAK2 = "PAK251.PAK"
)

func TestOpenReader(t *testing.T) {
	r, err := pak.OpenReader(filepath.Join(testdata, testPAK))
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, len(r.Files), 3)

	for _, entry := range r.Files {
		t.Run(entry.Name, func(t *testing.T) {
			be.Equal(t, entry.Method, arc.Method(pak.MethodCrushed))

			rc, oErr := entry.Open()
			be.Err(t, oErr, nil)
			got, rErr := io.ReadAll(rc)
			_ = rc.Close()
			be.Err(t, rErr, nil)
			be.Equal(t, int64(len(got)), int64(entry.Size))

			want, fErr := os.ReadFile(filepath.Join(testdata, entry.Name))
			be.Err(t, fErr, nil)
			be.Equal(t, got, want)
		})
	}
}

func TestPAK251(t *testing.T) {
	r, err := pak.OpenReader(filepath.Join(testdata, testPAK2))
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, len(r.Files), 3)

	for _, entry := range r.Files {
		t.Run(entry.Name, func(t *testing.T) {
			rc, oErr := entry.Open()
			be.Err(t, oErr, nil)
			got, rErr := io.ReadAll(rc)
			_ = rc.Close()
			be.Err(t, rErr, nil)
			be.Equal(t, int64(len(got)), int64(entry.Size))

			want, fErr := os.ReadFile(filepath.Join(testdata, entry.Name))
			be.Err(t, fErr, nil)
			be.Equal(t, got, want)
		})
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()

	_, err := pak.NewReader(bytes.NewReader([]byte("not a pak")), 9)
	be.Err(t, err, arc.ErrFormat)
}

func TestRegister(t *testing.T) {
	pak.Register()

	r, err := arc.OpenReader(filepath.Join(testdata, testPAK))
	be.Err(t, err, nil)
	defer r.Close()

	rc, err := r.Files[0].Open()
	be.Err(t, err, nil)
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	be.Err(t, err, nil)
	be.Equal(t, int64(len(got)), int64(r.Files[0].Size))
}

func TestReadComment(t *testing.T) {
	t.Parallel()

	const (
		marker    = 0x1A
		info      = 20
		cmtSub    = 0
		cmtText   = "hello pak"
		cmtRecLen = 1 + len(cmtText) + 1
	)
	var buf bytes.Buffer
	buf.Write([]byte{marker, info})
	var l [2]byte
	binary.LittleEndian.PutUint16(l[:], uint16(cmtRecLen))
	buf.Write(l[:])
	buf.WriteByte(cmtSub)
	buf.WriteString(cmtText)
	buf.WriteByte(0)
	buf.Write([]byte{marker, 0})

	got, err := pak.ReadComment(bytes.NewReader(buf.Bytes()))
	be.Err(t, err, nil)
	be.Equal(t, got, cmtText)

	_, err = pak.ReadComment(bytes.NewReader([]byte("not a pak")))
	be.Err(t, err, arc.ErrFormat)
}
