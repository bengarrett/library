package arj_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/arj"
	"github.com/nalgeon/be"
)

const (
	testdata = "../testdata"
	testARJ  = "ARJ020B.ARJ"
)

func TestOpenReader(t *testing.T) {
	t.Parallel()

	r, err := arj.OpenReader(filepath.Join(testdata, testARJ))
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, len(r.File), 3)
	be.Equal(t, r.HostOS, arj.DOS)

	for _, entry := range r.File {
		be.Equal(t, entry.Method, arj.Most)
		be.Equal(t, entry.HostOS, arj.DOS)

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

	r, err := arj.OpenReader(filepath.Join(testdata, testARJ))
	be.Err(t, err, nil)
	defer r.Close()

	dest := t.TempDir()
	err = r.ExtractAll(dest)
	be.Err(t, err, nil)

	for _, entry := range r.File {
		st, sErr := os.Stat(filepath.Join(dest, entry.Name))
		be.Err(t, sErr, nil)
		be.Equal(t, st.Size(), int64(entry.Size))
	}
}

func TestStoredAndFastest(t *testing.T) {
	t.Parallel()

	r, err := arj.OpenReader(filepath.Join(testdata, "ARJ_ALL.ARJ"))
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, len(r.File), 3)
	methods := []arj.Method{arj.Stored, arj.Fastest, arj.Fastest}

	for i, entry := range r.File {
		be.Equal(t, entry.Method, methods[i])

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

func buildARJBlock(hdr []byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x60, 0xEA})
	var l [2]byte
	binary.LittleEndian.PutUint16(l[:], uint16(min(len(hdr), math.MaxUint16)))
	buf.Write(l[:])
	buf.Write(hdr)
	var c [4]byte
	binary.LittleEndian.PutUint32(c[:], crc32.ChecksumIEEE(hdr))
	buf.Write(c[:])
	buf.Write([]byte{0, 0})
	return buf.Bytes()
}

func buildUnsupportedMethodARJ(method byte) []byte {
	var buf bytes.Buffer
	mainHdr := make([]byte, 32)
	mainHdr[0] = 30
	buf.Write(buildARJBlock(mainHdr))

	var fileHdr bytes.Buffer
	fixed := make([]byte, 30)
	fixed[0] = 30
	fixed[5] = method
	fileHdr.Write(fixed)
	fileHdr.WriteString("BAD.TXT")
	fileHdr.WriteByte(0)
	fileHdr.WriteByte(0)
	buf.Write(buildARJBlock(fileHdr.Bytes()))
	buf.Write([]byte{0x60, 0xEA, 0, 0})
	return buf.Bytes()
}

func TestExtractTargets(t *testing.T) {
	t.Parallel()

	r, err := arj.OpenReader(filepath.Join(testdata, testARJ))
	be.Err(t, err, nil)
	defer r.Close()

	dest := t.TempDir()
	err = r.ExtractAll(dest, "TESTDAT2.TXT")
	be.Err(t, err, nil)

	_, err = os.Stat(filepath.Join(dest, "TESTDAT2.TXT"))
	be.Err(t, err, nil)
	_, err = os.Stat(filepath.Join(dest, "TESTDAT1.TXT"))
	be.True(t, errors.Is(err, os.ErrNotExist))
}

func TestErrors(t *testing.T) {
	t.Parallel()

	_, err := arj.NewReader(bytes.NewReader(nil), 0)
	be.Err(t, err, arj.ErrFormat)

	_, err = arj.NewReader(bytes.NewReader([]byte("not an arj")), 10)
	be.Err(t, err, arj.ErrFormat)

	// Unsupported compression method.
	unk := buildUnsupportedMethodARJ(9)
	ru, err := arj.NewReader(bytes.NewReader(unk), int64(len(unk)))
	be.Err(t, err, nil)
	_, err = ru.File[0].Open()
	be.True(t, errors.Is(err, arj.ErrMethod))

	// Corrupt a byte in ARJ_ALL.ARJ's stored TESTDAT1.TXT payload to trigger ErrCRCMismatch.
	raw, err := os.ReadFile(filepath.Join(testdata, "ARJ_ALL.ARJ"))
	be.Err(t, err, nil)
	raw[200] ^= 0xFF

	r, err := arj.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)
	_, err = r.File[0].Open()
	be.Err(t, err, arj.ErrCRC)
}

func TestReadComment(t *testing.T) {
	t.Parallel()

	var mainHdr bytes.Buffer
	fixed := make([]byte, 30)
	fixed[0] = 30
	mainHdr.Write(fixed)
	mainHdr.WriteString("test.arj\x00")
	mainHdr.WriteString("hello arj\x00")
	data := buildARJBlock(mainHdr.Bytes())

	got, err := arj.ReadComment(bytes.NewReader(data))
	be.Err(t, err, nil)
	be.Equal(t, got, "hello arj")

	bad := append([]byte(nil), data...)
	bad[10] ^= 0xFF
	_, err = arj.ReadComment(bytes.NewReader(bad))
	be.True(t, errors.Is(err, arj.ErrFormat))

	_, err = arj.ReadComment(bytes.NewReader([]byte("not arj")))
	be.True(t, errors.Is(err, arj.ErrFormat))
}

func TestHostOS(t *testing.T) {
	t.Parallel()

	cases := []struct {
		os   arj.HostOS
		want string
	}{
		{arj.DOS, "MS-DOS"},
		{arj.PRIMOS, "PRIMOS"},
		{arj.UNIX, "UNIX"},
		{arj.Amiga, "Amiga"},
		{arj.Mac, "Mac"},
		{arj.OS2, "OS/2"},
		{arj.AppleGS, "Apple IIGS"},
		{arj.AtariST, "Atari ST"},
		{arj.NeXT, "NeXT"},
		{arj.VMS, "VAX/VMS"},
		{arj.Win95, "Windows 95"},
		{arj.WinNT, "Windows NT"},
		{arj.HostOS(99), "unknown(99)"},
	}
	for _, tc := range cases {
		be.Equal(t, tc.os.String(), tc.want)
	}

	var buf bytes.Buffer
	mainHdr := make([]byte, 32)
	mainHdr[0] = 30
	mainHdr[3] = byte(arj.UNIX)
	buf.Write(buildARJBlock(mainHdr))

	var fileHdr bytes.Buffer
	fixed := make([]byte, 30)
	fixed[0] = 30
	fixed[3] = byte(arj.Amiga)
	fileHdr.Write(fixed)
	fileHdr.WriteString("A.TXT\x00\x00")
	buf.Write(buildARJBlock(fileHdr.Bytes()))
	buf.Write([]byte{0x60, 0xEA, 0, 0})

	r, err := arj.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	be.Err(t, err, nil)
	be.Equal(t, r.HostOS, arj.UNIX)
	be.Equal(t, r.File[0].HostOS, arj.Amiga)
}
