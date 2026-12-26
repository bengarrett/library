package iso9660_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/bengarrett/library/disk/bincue"
	"github.com/bengarrett/library/disk/iso9660"
	"github.com/nalgeon/be"
)

func TestReadFromBinCue(t *testing.T) {
	t.Parallel()

	bin, err := bincue.OpenReader("../../testdata/TEST.BIN")
	be.Err(t, err, nil)
	defer bin.Close()

	iso, err := iso9660.NewReader(bin, bin.Size())
	be.Err(t, err, nil)
	be.Equal(t, iso.Volume, "TESTDISC")
	be.Equal(t, strings.HasPrefix(iso.Preparer, "XORRISO-"), true)
	be.Equal(t, iso.Created, time.Date(2026, time.December, 15, 10, 23, 38, 0, time.UTC))
	be.Equal(t, iso.Modified, time.Date(2026, time.December, 15, 10, 23, 38, 0, time.UTC))
	be.Equal(t, iso.Expires.IsZero(), true)
	be.Equal(t, iso.Effective.IsZero(), true)
	be.Equal(t, len(iso.File), 2)

	for _, f := range iso.File {
		want, err := os.ReadFile(filepath.Join("..", "..", "testdata", f.Name))
		be.Err(t, err, nil)
		be.Equal(t, int(f.Size), len(want))

		rc, err := f.Open()
		be.Err(t, err, nil)
		got, err := io.ReadAll(rc)
		be.Err(t, err, nil)
		be.Err(t, rc.Close(), nil)
		be.Equal(t, bytes.Equal(got, want), true)
	}
}

func TestExtract(t *testing.T) {
	t.Parallel()

	bin, err := bincue.OpenReader("../../testdata/TEST.BIN")
	be.Err(t, err, nil)
	defer bin.Close()

	dst := t.TempDir()
	r, err := iso9660.NewReader(bin, bin.Size())
	be.Err(t, err, nil)
	err = r.ExtractAll(dst)
	be.Err(t, err, nil)

	for _, name := range []string{"TESTDAT1.TXT", "TESTDAT2.TXT"} {
		want, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
		be.Err(t, err, nil)
		got, err := os.ReadFile(filepath.Join(dst, name))
		be.Err(t, err, nil)
		be.Equal(t, bytes.Equal(got, want), true)
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()

	t.Run("too small", func(t *testing.T) {
		t.Parallel()
		_, err := iso9660.NewReader(bytes.NewReader(make([]byte, 100)), 100)
		be.Equal(t, errors.Is(err, iso9660.ErrFormat), true)
	})

	t.Run("missing descriptor", func(t *testing.T) {
		t.Parallel()
		b := make([]byte, 20*2048)
		_, err := iso9660.NewReader(bytes.NewReader(b), int64(len(b)))
		be.Equal(t, errors.Is(err, iso9660.ErrFormat), true)
	})
}

func encodeUTF16BE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.BigEndian.PutUint16(b[i*2:i*2+2], v)
	}
	return b
}

func writeDirRec(dst []byte, lba, size uint32, isDir bool, name []byte) int {
	nameLen := len(name)
	recLen := 33 + nameLen
	if recLen%2 != 0 {
		recLen++
	}
	if recLen > 255 || nameLen < 0 || nameLen > 255 {
		panic("directory record too large")
	}
	dst[0] = byte(recLen)
	binary.LittleEndian.PutUint32(dst[2:6], lba)
	binary.LittleEndian.PutUint32(dst[10:14], size)
	dst[18] = 126
	dst[19] = 12
	dst[20] = 15
	if isDir {
		dst[25] = 0x02
	}
	dst[32] = byte(nameLen)
	copy(dst[33:], name)
	return recLen
}

func TestJolietSubdir(t *testing.T) {
	t.Parallel()

	// 22 sectors: 16=PVD, 17=Joliet SVD, 18=Terminator, 19=root dir, 20=sub dir, 21=file data.
	img := make([]byte, 22*2048)

	// PVD at sector 16.
	pvd := img[16*2048 : 17*2048]
	pvd[0] = 1
	copy(pvd[1:6], "CD001")
	copy(pvd[40:72], "PRIMARY_ID")
	binary.LittleEndian.PutUint32(pvd[156+2:156+6], 19)
	binary.LittleEndian.PutUint32(pvd[156+10:156+14], 2048)

	// Joliet SVD at sector 17 (blank Volume ID should fall back to PRIMARY_ID).
	svd := img[17*2048 : 18*2048]
	svd[0] = 2
	copy(svd[1:6], "CD001")
	copy(svd[88:91], "%/E")
	binary.LittleEndian.PutUint32(svd[156+2:156+6], 19)
	binary.LittleEndian.PutUint32(svd[156+10:156+14], 2048)

	// Terminator at sector 18.
	term := img[18*2048 : 19*2048]
	term[0] = 255
	copy(term[1:6], "CD001")

	// Root directory at sector 19 containing "SubFolder" -> sector 20.
	rootDir := img[19*2048 : 20*2048]
	off := writeDirRec(rootDir, 19, 2048, true, []byte{0x00})
	off += writeDirRec(rootDir[off:], 19, 2048, true, []byte{0x01})
	writeDirRec(rootDir[off:], 20, 2048, true, encodeUTF16BE("SubFolder"))

	// Subdirectory at sector 20 containing "Long File Name.txt;1" -> sector 21.
	payload := []byte("hello joliet")
	subDir := img[20*2048 : 21*2048]
	off = writeDirRec(subDir, 20, 2048, true, []byte{0x00})
	off += writeDirRec(subDir[off:], 19, 2048, true, []byte{0x01})
	writeDirRec(subDir[off:], 21, 12, false, encodeUTF16BE("Long File Name.txt;1"))
	copy(img[21*2048:], payload)

	r, err := iso9660.NewReader(bytes.NewReader(img), int64(len(img)))
	be.Err(t, err, nil)
	be.Equal(t, r.Volume, "PRIMARY_ID")
	be.Equal(t, len(r.File), 1)
	be.Equal(t, r.File[0].Name, "SubFolder/Long File Name.txt")

	rc, err := r.File[0].Open()
	be.Err(t, err, nil)
	got, err := io.ReadAll(rc)
	be.Err(t, err, nil)
	be.Err(t, rc.Close(), nil)
	be.Equal(t, string(got), "hello joliet")
}
