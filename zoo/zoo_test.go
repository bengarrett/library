package zoo_test

import (
	"bytes"
	"encoding/binary"
	"errors"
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

func TestReadComment(t *testing.T) {
	t.Parallel()

	const (
		magic   = 0xFDC4A7DC
		extLen  = 42
		cmtText = "hello zoo"
	)

	// ZOO 2.0+ archive with comment right after the 42-byte header.
	var v2 [extLen]byte
	binary.LittleEndian.PutUint32(v2[20:24], magic)
	binary.LittleEndian.PutUint32(v2[24:28], extLen)
	binary.LittleEndian.PutUint32(v2[28:32], uint32(-extLen&0xFFFFFFFF))
	binary.LittleEndian.PutUint32(v2[35:39], extLen)
	binary.LittleEndian.PutUint16(v2[39:41], uint16(len(cmtText)))

	var buf bytes.Buffer
	buf.Write(v2[:])
	buf.WriteString(cmtText)

	got, err := zoo.ReadComment(bytes.NewReader(buf.Bytes()))
	be.Err(t, err, nil)
	be.Equal(t, got, cmtText)

	// ZOO 1.x header (zooStart < 42) has no comment.
	const baseLen = 34
	var v1 [baseLen]byte
	binary.LittleEndian.PutUint32(v1[20:24], magic)
	binary.LittleEndian.PutUint32(v1[24:28], baseLen)
	binary.LittleEndian.PutUint32(v1[28:32], uint32(-baseLen&0xFFFFFFFF))

	got, err = zoo.ReadComment(bytes.NewReader(v1[:]))
	be.Err(t, err, nil)
	be.Equal(t, got, "")

	_, err = zoo.ReadComment(bytes.NewReader([]byte("not zoo")))
	be.True(t, errors.Is(err, zoo.ErrFormat))
}

func TestReaderComments(t *testing.T) {
	t.Parallel()

	const (
		magic     = 0xFDC4A7DC
		extLen    = 42
		dirLen    = 51
		archCmt   = "archive note"
		fileCmt   = "file note"
		payload   = "hi"
		dirOff    = extLen + len(archCmt)
		dataOff   = dirOff + dirLen
		cmtOff    = dataOff + len(payload)
		eofDirOff = cmtOff + len(fileCmt)
	)

	var buf bytes.Buffer

	var hdr [extLen]byte
	binary.LittleEndian.PutUint32(hdr[20:24], magic)
	binary.LittleEndian.PutUint32(hdr[24:28], uint32(dirOff))
	binary.LittleEndian.PutUint32(hdr[28:32], uint32(-dirOff&0xFFFFFFFF))
	binary.LittleEndian.PutUint32(hdr[35:39], extLen)
	binary.LittleEndian.PutUint16(hdr[39:41], uint16(len(archCmt)))
	buf.Write(hdr[:])
	buf.WriteString(archCmt)

	var entry [dirLen]byte
	binary.LittleEndian.PutUint32(entry[0:4], magic)
	binary.LittleEndian.PutUint32(entry[6:10], uint32(eofDirOff))
	binary.LittleEndian.PutUint32(entry[10:14], uint32(dataOff))
	binary.LittleEndian.PutUint16(entry[18:20], zoo.CRC16([]byte(payload)))
	binary.LittleEndian.PutUint32(entry[20:24], uint32(len(payload)))
	binary.LittleEndian.PutUint32(entry[24:28], uint32(len(payload)))
	binary.LittleEndian.PutUint32(entry[32:36], uint32(cmtOff))
	binary.LittleEndian.PutUint16(entry[36:38], uint16(len(fileCmt)))
	copy(entry[38:51], "A.TXT")
	buf.Write(entry[:])
	buf.WriteString(payload)
	buf.WriteString(fileCmt)

	var eof [dirLen]byte
	binary.LittleEndian.PutUint32(eof[0:4], magic)
	buf.Write(eof[:])

	r, err := zoo.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	be.Err(t, err, nil)
	be.Equal(t, r.Comment, archCmt)
	be.Equal(t, len(r.Files), 1)
	be.Equal(t, r.Files[0].Name, "A.TXT")
	be.Equal(t, r.Files[0].Comment, fileCmt)
}
