package arc_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/arc"
	"github.com/nalgeon/be"
)

const (
	testdata  = "../testdata"
	arc601    = "ARC601.ARC"
	arcOld    = "ARC_OLD.ARC"
	arcStored = "ARC_STOR.ARC"
	arcPacked = "ARC_PACK.ARC"
	arcSque   = "ARC_SQUE.ARC"
	arcCru5   = "ARC_CRU5.ARC"
	arcCru6   = "ARC_CRU6.ARC"
	arcCru7   = "ARC_CRU7.ARC"
	arcSquash = "ARC_SQUA.ARC"
)

func TestReader(t *testing.T) {
	t.Parallel()

	r, err := arc.OpenReader(filepath.Join(testdata, arc601))
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, len(r.File), 3)

	expected := map[string]struct {
		size uint32
		crc  uint16
	}{
		"TESTDAT1.TXT": {2009, 0xE60D},
		"TESTDAT2.TXT": {469, 0xD0AF},
		"TESTDAT3.TXT": {81410, 0xE2C5},
	}

	for _, entry := range r.File {
		exp, ok := expected[entry.Name]
		be.True(t, ok)
		be.Equal(t, entry.Size, exp.size)
		be.Equal(t, entry.CRC, exp.crc)

		rc, oErr := entry.Open()
		be.Err(t, oErr, nil)
		buf, rErr := io.ReadAll(rc)
		_ = rc.Close()
		be.Err(t, rErr, nil)
		be.Equal(t, int64(len(buf)), int64(exp.size))
	}
}

func TestMethods(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		file    string
		method  arc.Method
		entries int
	}{
		{"Old Stored (Method 1)", arcOld, arc.OldStored, 1},
		{"Stored (Method 2)", arcStored, arc.Stored, 3},
		{"Packed (Method 3)", arcPacked, arc.Packed, 1},
		{"Squeezed (Method 4)", arcSque, arc.Squeezed, 1},
		{"Old Crunched (Method 5)", arcCru5, arc.Crunched5, 1},
		{"Old Crunched RLE (Method 6)", arcCru6, arc.Crunched6, 1},
		{"Crunched New Hash (Method 7)", arcCru7, arc.Crunched7, 1},
		{"Crunched (Method 8)", arc601, arc.Crunched8, 3},
		{"Squashed (Method 9)", arcSquash, arc.Squashed, 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(testdata, tt.file)
			r, err := arc.OpenReader(path)
			be.Err(t, err, nil)
			defer r.Close()

			be.Equal(t, len(r.File), tt.entries)
			be.Equal(t, r.File[0].Method, tt.method)

			dest := t.TempDir()
			err = r.ExtractAll(dest)
			be.Err(t, err, nil)

			for _, entry := range r.File {
				st, sErr := os.Stat(filepath.Join(dest, entry.Name))
				be.Err(t, sErr, nil)
				be.Equal(t, st.Size(), int64(entry.Size))
			}
		})
	}
}

func BenchmarkCrunched(b *testing.B) {
	data, err := os.ReadFile(filepath.Join(testdata, arc601))
	if err != nil {
		b.Fatal(err)
	}
	r, err := arc.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		b.Fatal(err)
	}
	// Files[2] is TESTDAT3.TXT (81,410 bytes, Method 8 Crunched).
	entry := r.File[2]
	b.SetBytes(int64(entry.Size))
	b.ReportAllocs()

	for b.Loop() {
		rc, oErr := entry.Open()
		if oErr != nil {
			b.Fatal(oErr)
		}
		_, _ = io.Copy(io.Discard, rc)
		_ = rc.Close()
	}
}

func buildStoredARC(name string, method byte, data []byte, crc uint16) []byte {
	const (
		marker    = 0x1A
		headerLen = 27
	)
	var buf bytes.Buffer
	buf.WriteByte(marker)
	buf.WriteByte(method)

	var hdr [headerLen]byte
	copy(hdr[:13], name)
	size := uint32(min(len(data), math.MaxUint32))
	binary.LittleEndian.PutUint32(hdr[13:17], size)
	binary.LittleEndian.PutUint16(hdr[21:23], crc)
	binary.LittleEndian.PutUint32(hdr[23:27], size)
	buf.Write(hdr[:])
	buf.Write(data)
	buf.WriteByte(marker)
	buf.WriteByte(0)
	return buf.Bytes()
}

func TestErrors(t *testing.T) {
	t.Parallel()

	t.Run("InvalidArchive", func(t *testing.T) {
		t.Parallel()
		_, err := arc.NewReader(bytes.NewReader([]byte("not an arc")), 10)
		be.True(t, errors.Is(err, arc.ErrFormat))
	})

	t.Run("EmptyArchive", func(t *testing.T) {
		t.Parallel()
		_, err := arc.NewReader(bytes.NewReader(nil), 0)
		be.True(t, errors.Is(err, arc.ErrFormat))
	})

	t.Run("CRCMismatch", func(t *testing.T) {
		t.Parallel()
		raw := buildStoredARC("BAD.TXT", byte(arc.Stored), []byte("hello"), 0x1234)
		r, err := arc.NewReader(bytes.NewReader(raw), int64(len(raw)))
		be.Err(t, err, nil)

		_, err = r.File[0].Open()
		be.True(t, errors.Is(err, arc.ErrCRC))
	})

	t.Run("UnsupportedMethod", func(t *testing.T) {
		t.Parallel()
		payload := []byte("hello")
		raw := buildStoredARC("UNK.TXT", 19, payload, arc.CRC16(payload))
		r, err := arc.NewReader(bytes.NewReader(raw), int64(len(raw)))
		be.Err(t, err, nil)

		_, err = r.File[0].Open()
		be.True(t, errors.Is(err, arc.ErrMethod))
	})
}

func TestRegisterDecompressor(t *testing.T) {
	t.Parallel()

	payload := []byte("custom")
	wantCRC := arc.CRC16(payload)
	const customMethod = 15
	raw := buildStoredARC("CUST.TXT", customMethod, []byte("ignored"), wantCRC)

	r, err := arc.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)

	r.RegisterDecompressor(customMethod, func(_ io.Reader) ([]byte, error) {
		return payload, nil
	})

	rc, err := r.File[0].Open()
	be.Err(t, err, nil)
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	be.Err(t, err, nil)
	be.Equal(t, string(got), string(payload))
}

func TestRegisterGlobalDecompressor(t *testing.T) {
	payload := []byte("global")
	wantCRC := arc.CRC16(payload)
	const customMethod = 16
	raw := buildStoredARC("GLOB.TXT", customMethod, []byte("ignored"), wantCRC)

	arc.RegisterDecompressor(customMethod, func(_ io.Reader) ([]byte, error) {
		return payload, nil
	})

	r, err := arc.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)

	rc, err := r.File[0].Open()
	be.Err(t, err, nil)
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	be.Err(t, err, nil)
	be.Equal(t, string(got), string(payload))
}

func TestExtractTargets(t *testing.T) {
	t.Parallel()

	r, err := arc.OpenReader(filepath.Join(testdata, arc601))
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

func TestCRC16(t *testing.T) {
	t.Parallel()

	be.Equal(t, arc.CRC16(nil), uint16(0))
	be.Equal(t, arc.CRC16([]byte("123456789")), uint16(0xBB3D))
}

func TestReadComment(t *testing.T) {
	t.Parallel()

	const (
		marker    = 0x1A
		info      = 20
		cmtSub    = 0
		cmtText   = "hello arc"
		cmtRecLen = 1 + len(cmtText) + 1 // subtype + text + NUL
	)
	var buf bytes.Buffer
	// Stored entry before the comment record.
	entry := buildStoredARC("A.TXT", 2, []byte("hi"), arc.CRC16([]byte("hi")))
	buf.Write(entry[:len(entry)-2]) // trim EOF marker
	// Method 20 info record with subtype 0 comment.
	buf.Write([]byte{marker, info})
	var l [2]byte
	binary.LittleEndian.PutUint16(l[:], uint16(cmtRecLen))
	buf.Write(l[:])
	buf.WriteByte(cmtSub)
	buf.WriteString(cmtText)
	buf.WriteByte(0)
	buf.Write([]byte{marker, 0})

	got, err := arc.ReadComment(bytes.NewReader(buf.Bytes()))
	be.Err(t, err, nil)
	be.Equal(t, got, cmtText)

	r, err := arc.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	be.Err(t, err, nil)
	be.Equal(t, r.Comment, cmtText)
	be.Equal(t, len(r.File), 1)
	be.Equal(t, r.File[0].Name, "A.TXT")

	_, err = arc.ReadComment(bytes.NewReader([]byte("not arc")))
	be.True(t, errors.Is(err, arc.ErrFormat))
}

func TestFileComment(t *testing.T) {
	t.Parallel()

	const (
		marker    = 0x1A
		fileInfo  = 21
		cmtSub    = 0
		fileCmt   = "entry note"
		cmtRecLen = 1 + len(fileCmt) + 1
	)
	var buf bytes.Buffer
	entry := buildStoredARC("A.TXT", 2, []byte("hi"), arc.CRC16([]byte("hi")))
	buf.Write(entry[:len(entry)-2])
	buf.Write([]byte{marker, fileInfo})
	var l [2]byte
	binary.LittleEndian.PutUint16(l[:], uint16(cmtRecLen))
	buf.Write(l[:])
	buf.WriteByte(cmtSub)
	buf.WriteString(fileCmt)
	buf.WriteByte(0)
	buf.Write([]byte{marker, 0})

	r, err := arc.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	be.Err(t, err, nil)
	be.Equal(t, r.Comment, "")
	be.Equal(t, len(r.File), 1)
	be.Equal(t, r.File[0].Comment, fileCmt)

	got, err := arc.ReadComment(bytes.NewReader(buf.Bytes()))
	be.Err(t, err, nil)
	be.Equal(t, got, "")
}

func TestSkipInfoRecords(t *testing.T) {
	t.Parallel()

	const (
		marker  = 0x1A
		osInfo  = 22
		resInfo = 29
		cmtText = "after os info"
	)
	writeInfo := func(dst *bytes.Buffer, method, subtype byte, payload string) {
		dst.Write([]byte{marker, method})
		var l [2]byte
		recLen := uint16(min(1+len(payload)+1, math.MaxUint16))
		binary.LittleEndian.PutUint16(l[:], recLen)
		dst.Write(l[:])
		dst.WriteByte(subtype)
		dst.WriteString(payload)
		dst.WriteByte(0)
	}

	var buf bytes.Buffer
	// Method 22 (OS info) and reserved method 29 with subtype 0 must be skipped cleanly,
	// without corrupting offsets or leaking their payloads as comments.
	writeInfo(&buf, osInfo, 0, "MSDOS")
	writeInfo(&buf, resInfo, 0, "RESERVED")
	entry := buildStoredARC("A.TXT", byte(arc.Stored), []byte("hi"), arc.CRC16([]byte("hi")))
	buf.Write(entry[:len(entry)-2])
	writeInfo(&buf, 20, 0, cmtText)
	buf.Write([]byte{marker, 0})

	r, err := arc.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	be.Err(t, err, nil)
	be.Equal(t, len(r.File), 1)
	be.Equal(t, r.File[0].Name, "A.TXT")
	be.Equal(t, r.Comment, cmtText)

	got, err := arc.ReadComment(bytes.NewReader(buf.Bytes()))
	be.Err(t, err, nil)
	be.Equal(t, got, cmtText)

	// Truncated info record in ReadComment returns ErrFormat.
	bad := []byte{marker, osInfo, 0}
	_, err = arc.ReadComment(bytes.NewReader(bad))
	be.True(t, errors.Is(err, arc.ErrFormat))

	// Zero-length info record in ReadComment returns ErrFormat.
	zero := []byte{marker, osInfo, 0, 0}
	_, err = arc.ReadComment(bytes.NewReader(zero))
	be.True(t, errors.Is(err, arc.ErrFormat))
}
