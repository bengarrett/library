package dcl_test

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"math"
	"testing"

	pkdcl "github.com/bengarrett/library/dcl"
	zipdcl "github.com/bengarrett/library/zip/dcl"
	"github.com/nalgeon/be"
)

// buildMethod10Zip constructs a minimal valid ZIP containing one Method 10
// entry whose compressed payload is raw.
func buildMethod10Zip(t *testing.T, name string, raw, want []byte) []byte {
	t.Helper()

	var buf bytes.Buffer
	crc := crc32.ChecksumIEEE(want)
	compLen := uint32(min(len(raw), math.MaxUint32))
	uncompLen := uint32(min(len(want), math.MaxUint32))
	nameLen := uint16(min(len(name), math.MaxUint16))

	// Local file header.
	var lfh [30]byte
	binary.LittleEndian.PutUint32(lfh[0:4], 0x04034b50)
	binary.LittleEndian.PutUint16(lfh[4:6], 20)
	binary.LittleEndian.PutUint16(lfh[8:10], zipdcl.Method)
	binary.LittleEndian.PutUint32(lfh[14:18], crc)
	binary.LittleEndian.PutUint32(lfh[18:22], compLen)
	binary.LittleEndian.PutUint32(lfh[22:26], uncompLen)
	binary.LittleEndian.PutUint16(lfh[26:28], nameLen)
	buf.Write(lfh[:])
	buf.WriteString(name)
	buf.Write(raw)

	cdOffset := uint32(min(max(buf.Len(), 0), math.MaxUint32))

	// Central directory header.
	var cdh [46]byte
	binary.LittleEndian.PutUint32(cdh[0:4], 0x02014b50)
	binary.LittleEndian.PutUint16(cdh[4:6], 20)
	binary.LittleEndian.PutUint16(cdh[6:8], 20)
	binary.LittleEndian.PutUint16(cdh[10:12], zipdcl.Method)
	binary.LittleEndian.PutUint32(cdh[16:20], crc)
	binary.LittleEndian.PutUint32(cdh[20:24], compLen)
	binary.LittleEndian.PutUint32(cdh[24:28], uncompLen)
	binary.LittleEndian.PutUint16(cdh[28:30], nameLen)
	buf.Write(cdh[:])
	buf.WriteString(name)

	cdSize := uint32(min(max(buf.Len()-int(cdOffset), 0), math.MaxUint32))

	// End of central directory record.
	var eocd [22]byte
	binary.LittleEndian.PutUint32(eocd[0:4], 0x06054b50)
	binary.LittleEndian.PutUint16(eocd[8:10], 1)
	binary.LittleEndian.PutUint16(eocd[10:12], 1)
	binary.LittleEndian.PutUint32(eocd[12:16], cdSize)
	binary.LittleEndian.PutUint32(eocd[16:20], cdOffset)
	buf.Write(eocd[:])

	return buf.Bytes()
}

func TestRegister(t *testing.T) {
	t.Parallel()
	zipdcl.Register()

	// Reference vector from Mark Adler's blast.c:
	// binary literals, 1 KiB dictionary -> "AIAIAIAIAIAIA"
	stream := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	want := []byte("AIAIAIAIAIAIA")
	archive := buildMethod10Zip(t, "blast.txt", stream, want)

	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	be.Err(t, err, nil)
	be.Equal(t, len(zr.File), 1)
	be.Equal(t, zr.File[0].Method, zipdcl.Method)

	rc, err := zr.File[0].Open()
	be.Err(t, err, nil)
	defer rc.Close()

	got, err := io.ReadAll(rc)
	be.Err(t, err, nil)
	be.Equal(t, string(got), string(want))
}

func TestRegisterBadHeader(t *testing.T) {
	t.Parallel()
	zipdcl.Register()

	archive := buildMethod10Zip(t, "bad.bin", []byte{0x02, 0x04}, []byte("x"))
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	be.Err(t, err, nil)

	rc, err := zr.File[0].Open()
	be.Err(t, err, nil)
	defer rc.Close()

	_, err = io.ReadAll(rc)
	be.Err(t, err, pkdcl.ErrFormat)
}
