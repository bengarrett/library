package zipcrypto_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/zip/zipcrypto"
	"github.com/nalgeon/be"
)

// encryptStream encrypts data with ZipCrypto using a deterministic 12-byte
// header ending in check.
func encryptStream(password string, check byte, data []byte) []byte {
	k0 := uint32(0x12345678)
	k1 := uint32(0x23456789)
	k2 := uint32(0x34567890)
	rawCRC := func(c uint32, b byte) uint32 {
		return (c >> 8) ^ crc32.IEEETable[(c^uint32(b))&0xFF]
	}
	update := func(b byte) {
		k0 = rawCRC(k0, b)
		k1 += k0 & 0xFF
		k1 = k1*134775813 + 1
		k2 = rawCRC(k2, byte(k1>>24))
	}
	nextByte := func() byte {
		temp := (k2 & 0xFFFF) | 2
		return byte(((temp * (temp ^ 1)) >> 8) & 0xFF)
	}
	for i := range len(password) {
		update(password[i])
	}

	var hdr [12]byte
	for i := range 11 {
		hdr[i] = byte(i * 17)
	}
	hdr[11] = check

	out := make([]byte, 0, len(hdr)+len(data))
	for _, b := range hdr {
		out = append(out, b^nextByte())
		update(b)
	}
	for _, b := range data {
		out = append(out, b^nextByte())
		update(b)
	}
	return out
}

func deflateData(t *testing.T, src []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	be.Err(t, err, nil)
	_, err = fw.Write(src)
	be.Err(t, err, nil)
	be.Err(t, fw.Close(), nil)
	return buf.Bytes()
}

func writeZipCentralDir(
	buf *bytes.Buffer, name string, method, flags, modTime uint16, crc, compLen, uncompLen, cdOffset uint32,
) {
	nameLen := uint16(min(len(name), math.MaxUint16))
	var cdh [46]byte
	binary.LittleEndian.PutUint32(cdh[0:4], 0x02014b50)
	binary.LittleEndian.PutUint16(cdh[4:6], 20)
	binary.LittleEndian.PutUint16(cdh[6:8], 20)
	binary.LittleEndian.PutUint16(cdh[8:10], flags)
	binary.LittleEndian.PutUint16(cdh[10:12], method)
	binary.LittleEndian.PutUint16(cdh[12:14], modTime)
	binary.LittleEndian.PutUint32(cdh[16:20], crc)
	binary.LittleEndian.PutUint32(cdh[20:24], compLen)
	binary.LittleEndian.PutUint32(cdh[24:28], uncompLen)
	binary.LittleEndian.PutUint16(cdh[28:30], nameLen)
	buf.Write(cdh[:])
	buf.WriteString(name)

	cdSize := uint32(min(max(buf.Len()-int(cdOffset), 0), math.MaxUint32))
	var eocd [22]byte
	binary.LittleEndian.PutUint32(eocd[0:4], 0x06054b50)
	binary.LittleEndian.PutUint16(eocd[8:10], 1)
	binary.LittleEndian.PutUint16(eocd[10:12], 1)
	binary.LittleEndian.PutUint32(eocd[12:16], cdSize)
	binary.LittleEndian.PutUint32(eocd[16:20], cdOffset)
	buf.Write(eocd[:])
}

func buildEncryptedZip(t *testing.T, name string, method, flags, modTime uint16, password string, plain []byte) []byte {
	t.Helper()

	payload := plain
	if method == zip.Deflate {
		payload = deflateData(t, plain)
	}

	crc := crc32.ChecksumIEEE(plain)
	check := byte(crc >> 24)
	if flags&(1<<3) != 0 {
		check = byte(modTime >> 8)
	}
	raw := encryptStream(password, check, payload)

	compLen := uint32(min(max(len(raw), 0), math.MaxUint32))
	uncompLen := uint32(min(max(len(plain), 0), math.MaxUint32))
	nameLen := uint16(min(len(name), math.MaxUint16))

	var buf bytes.Buffer
	var lfh [30]byte
	binary.LittleEndian.PutUint32(lfh[0:4], 0x04034b50)
	binary.LittleEndian.PutUint16(lfh[4:6], 20)
	binary.LittleEndian.PutUint16(lfh[6:8], flags)
	binary.LittleEndian.PutUint16(lfh[8:10], method)
	binary.LittleEndian.PutUint16(lfh[10:12], modTime)
	binary.LittleEndian.PutUint32(lfh[14:18], crc)
	binary.LittleEndian.PutUint32(lfh[18:22], compLen)
	binary.LittleEndian.PutUint32(lfh[22:26], uncompLen)
	binary.LittleEndian.PutUint16(lfh[26:28], nameLen)
	buf.Write(lfh[:])
	buf.WriteString(name)
	buf.Write(raw)

	cdOffset := uint32(min(max(buf.Len(), 0), math.MaxUint32))
	writeZipCentralDir(&buf, name, method, flags, modTime, crc, compLen, uncompLen, cdOffset)
	return buf.Bytes()
}

func TestOpenRawFixture(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(filepath.Join("..", "..", "testdata", "TESTDAT2.TXT"))
	be.Err(t, err, nil)

	zr, err := zip.OpenReader(filepath.Join("..", "..", "testdata", "example-c.zip"))
	be.Err(t, err, nil)
	defer zr.Close()

	be.Equal(t, len(zr.File), 1)
	f := zr.File[0]
	be.True(t, zipcrypto.IsEncrypted(f))

	_, err = zipcrypto.OpenRaw(f, "wrong")
	be.Err(t, err, zipcrypto.ErrPassword)

	dr, err := zipcrypto.OpenRaw(f, "library")
	be.Err(t, err, nil)
	defer dr.Close()

	fr := flate.NewReader(dr)
	defer fr.Close()

	got, err := io.ReadAll(fr)
	be.Err(t, err, nil)
	be.Equal(t, string(got), string(want))
	be.Equal(t, crc32.ChecksumIEEE(got), f.CRC32)
}

func TestOpenRawDeflate(t *testing.T) {
	t.Parallel()

	want := []byte("hello traditional zipcrypto deflate world!")
	archive := buildEncryptedZip(t, "secret.txt", zip.Deflate, 1<<0, 0x1234, "opensesame", want)

	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	be.Err(t, err, nil)
	f := zr.File[0]
	be.True(t, zipcrypto.IsEncrypted(f))

	dr, err := zipcrypto.OpenRaw(f, "opensesame")
	be.Err(t, err, nil)
	defer dr.Close()

	fr := flate.NewReader(dr)
	defer fr.Close()

	got, err := io.ReadAll(fr)
	be.Err(t, err, nil)
	be.Equal(t, string(got), string(want))
}

func TestOpenRawStoreDataDescriptorCheck(t *testing.T) {
	t.Parallel()

	want := []byte("stored with data descriptor check byte")
	archive := buildEncryptedZip(t, "note.txt", zip.Store, (1<<0)|(1<<3), 0xAB12, "pw", want)

	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	be.Err(t, err, nil)

	dr, err := zipcrypto.OpenRaw(zr.File[0], "pw")
	be.Err(t, err, nil)
	defer dr.Close()

	got, err := io.ReadAll(dr)
	be.Err(t, err, nil)
	be.Equal(t, string(got), string(want))
}

func TestChunkedAndEmpty(t *testing.T) {
	t.Parallel()

	want := []byte("chunked zipcrypto read check")
	enc := encryptStream("", 0x42, want)
	r, err := zipcrypto.NewReader(bytes.NewReader(enc), "", 0x42)
	be.Err(t, err, nil)

	var out []byte
	buf := make([]byte, 5)
	for {
		n, readErr := r.Read(buf)
		out = append(out, buf[:n]...)
		if errors.Is(readErr, io.EOF) {
			break
		}
		be.Err(t, readErr, nil)
	}
	be.Equal(t, string(out), string(want))

	emptyEnc := encryptStream("pw", 0x99, nil)
	er, err := zipcrypto.NewReader(bytes.NewReader(emptyEnc), "pw", 0x99)
	be.Err(t, err, nil)
	got, err := io.ReadAll(er)
	be.Err(t, err, nil)
	be.Equal(t, len(got), 0)
}

func TestErrors(t *testing.T) {
	t.Parallel()

	t.Run("not encrypted", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create("plain.txt")
		be.Err(t, err, nil)
		_, err = w.Write([]byte("plain"))
		be.Err(t, err, nil)
		be.Err(t, zw.Close(), nil)

		zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		be.Err(t, err, nil)
		be.True(t, !zipcrypto.IsEncrypted(zr.File[0]))
		_, err = zipcrypto.OpenRaw(zr.File[0], "pw")
		be.Err(t, err, zipcrypto.ErrNotEncrypted)
	})

	t.Run("wrong password", func(t *testing.T) {
		t.Parallel()
		enc := encryptStream("right", 0x7A, []byte("secret"))
		_, err := zipcrypto.NewReader(bytes.NewReader(enc), "wrong", 0x7A)
		be.Err(t, err, zipcrypto.ErrPassword)
	})

	t.Run("truncated header", func(t *testing.T) {
		t.Parallel()
		_, err := zipcrypto.NewReader(bytes.NewReader([]byte{1, 2, 3}), "pw", 0)
		be.Err(t, err, zipcrypto.ErrFormat)
	})
}
