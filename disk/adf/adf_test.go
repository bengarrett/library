package adf_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bengarrett/library/disk/adf"
	"github.com/nalgeon/be"
)

const (
	testBlockSize = 512
	testDDSize    = 1760 * testBlockSize
)

func writeTestHeader(img []byte, blk, secType uint32, name string) {
	off := int(blk) * testBlockSize
	binary.BigEndian.PutUint32(img[off:], 2) // T_HEADER
	binary.BigEndian.PutUint32(img[off+508:], secType)
	n := min(len(name), 30)
	if n > 0 && n <= 30 {
		img[off+432] = byte(n)
	}
	copy(img[off+433:], name[:n])
	binary.BigEndian.PutUint32(img[off+420:], 4383) // 1990-01-01
}

func putU32(dst []byte, v int) {
	if v < 0 || v > 0x7fffffff {
		return
	}
	binary.BigEndian.PutUint32(dst, uint32(v))
}

func buildADF(t *testing.T, ffs bool, volName string, files map[string][]byte) []byte {
	t.Helper()
	img := make([]byte, testDDSize)
	copy(img[0:3], "DOS")
	if ffs {
		img[3] = 1
	}

	const rootBlk = 880
	writeTestHeader(img, rootBlk, 1, volName) // ST_ROOT

	nextBlk := uint32(881)
	slot := 0
	for name, data := range files {
		hdrBlk := nextBlk
		nextBlk++
		writeTestHeader(img, hdrBlk, 0xFFFFFFFD, name) // ST_FILE
		hdrOff := int(hdrBlk) * testBlockSize
		putU32(img[hdrOff+324:], len(data))

		binary.BigEndian.PutUint32(img[rootBlk*testBlockSize+24+slot*4:], hdrBlk)
		slot++

		chunkSize := testBlockSize
		if !ffs {
			chunkSize = 488
		}
		var dataBlks []uint32
		for pos := 0; pos < len(data); pos += chunkSize {
			chunk := data[pos:min(pos+chunkSize, len(data))]
			dBlk := nextBlk
			nextBlk++
			dataBlks = append(dataBlks, dBlk)
			dOff := int(dBlk) * testBlockSize
			if ffs {
				copy(img[dOff:], chunk)
			} else {
				binary.BigEndian.PutUint32(img[dOff:], 8) // T_DATA
				putU32(img[dOff+12:], len(chunk))
				copy(img[dOff+24:], chunk)
			}
		}
		for i, dBlk := range dataBlks {
			binary.BigEndian.PutUint32(img[hdrOff+24+(71-i)*4:], dBlk)
		}
	}

	return img
}

func TestReadOFSAndFFS(t *testing.T) {
	t.Parallel()

	payload := bytes.Repeat([]byte("Amiga!"), 200)
	for _, tc := range []struct {
		name string
		ffs  bool
	}{
		{"OFS", false},
		{"FFS", true},
	} {
		img := buildADF(t, tc.ffs, "Workbench", map[string][]byte{
			"README.TXT": payload,
		})
		r, err := adf.NewReader(bytes.NewReader(img), int64(len(img)))
		be.Err(t, err, nil)
		be.Equal(t, r.Volume, "Workbench")
		be.Equal(t, r.FFS, tc.ffs)
		be.Equal(t, len(r.File), 1)
		be.Equal(t, r.File[0].Name, "README.TXT")
		be.Equal(t, r.File[0].Size, int64(len(payload)))
		be.Equal(t, r.File[0].Modified.Year(), 1990)
		be.Equal(t, r.File[0].Modified.Month(), time.January)

		rc, err := r.File[0].Open()
		be.Err(t, err, nil)
		got, err := io.ReadAll(rc)
		be.Err(t, err, nil)
		be.Err(t, rc.Close(), nil)
		be.Equal(t, got, payload)
	}
}

func TestExtract(t *testing.T) {
	t.Parallel()

	img := buildADF(t, true, "DemoDisk", map[string][]byte{
		"hello.txt": []byte("hello amiga"),
	})
	dest := t.TempDir()
	r, err := adf.NewReader(bytes.NewReader(img), int64(len(img)))
	be.Err(t, err, nil)
	be.Err(t, r.ExtractAll(dest), nil)

	got, err := os.ReadFile(filepath.Join(dest, "hello.txt"))
	be.Err(t, err, nil)
	be.Equal(t, string(got), "hello amiga")
}

func TestInvalidFormat(t *testing.T) {
	t.Parallel()

	_, err := adf.NewReader(bytes.NewReader([]byte("not an adf")), 10)
	be.True(t, errors.Is(err, adf.ErrFormat))
}

func TestErrors(t *testing.T) {
	t.Parallel()

	badBoot := make([]byte, testDDSize)
	_, err := adf.NewReader(bytes.NewReader(badBoot), int64(len(badBoot)))
	be.True(t, errors.Is(err, adf.ErrNonDOS))

	badRoot := make([]byte, testDDSize)
	copy(badRoot[0:3], "DOS")
	_, err = adf.NewReader(bytes.NewReader(badRoot), int64(len(badRoot)))
	be.True(t, errors.Is(err, adf.ErrNonDOS))

	_, err = adf.OpenReader(filepath.Join(t.TempDir(), "missing.adf"))
	be.True(t, err != nil)
}

func TestEmptyFile(t *testing.T) {
	t.Parallel()

	img := buildADF(t, true, "Empty", map[string][]byte{"zero.txt": {}})
	r, err := adf.NewReader(bytes.NewReader(img), int64(len(img)))
	be.Err(t, err, nil)

	rc, err := r.File[0].Open()
	be.Err(t, err, nil)
	defer rc.Close()

	got, err := io.ReadAll(rc)
	be.Err(t, err, nil)
	be.Equal(t, len(got), 0)
}

func TestRootTimestamps(t *testing.T) {
	t.Parallel()

	img := buildADF(t, true, "Stamped", map[string][]byte{"a.txt": []byte("hi")})
	rootOff := 880 * testBlockSize
	binary.BigEndian.PutUint32(img[rootOff+472:], 5479) // 1993-01-01
	binary.BigEndian.PutUint32(img[rootOff+484:], 4748) // 1991-01-01

	r, err := adf.NewReader(bytes.NewReader(img), int64(len(img)))
	be.Err(t, err, nil)
	be.Equal(t, r.Modified.Year(), 1993)
	be.Equal(t, r.Modified.Month(), time.January)
	be.Equal(t, r.Modified.Day(), 1)
	be.Equal(t, r.Created.Year(), 1991)
	be.Equal(t, r.Created.Month(), time.January)
	be.Equal(t, r.Created.Day(), 1)
}
