package lha_test

import (
	"bytes"
	"encoding/binary"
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

			be.True(t, len(r.File) > 0)
			be.Equal(t, r.File[0].Method, tc.method)

			dest := t.TempDir()
			err = r.ExtractAll(dest)
			be.Err(t, err, nil)

			for _, entry := range r.File {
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
	_, err = r.File[0].Open()
	be.Err(t, err, lha.ErrCRC)
}

func TestExtractTargets(t *testing.T) {
	t.Parallel()

	r, err := lha.OpenReader(filepath.Join(testdata, "LH0.LZH"))
	be.Err(t, err, nil)
	defer r.Close()

	dest := t.TempDir()
	err = r.ExtractAll(dest, r.File[0].Name)
	be.Err(t, err, nil)

	entries, err := os.ReadDir(dest)
	be.Err(t, err, nil)
	be.Equal(t, len(entries), 1)
	be.Equal(t, entries[0].Name(), filepath.Base(r.File[0].Name))
}

func TestCRC16(t *testing.T) {
	t.Parallel()

	be.Equal(t, lha.CRC16(nil), uint16(0))
	be.Equal(t, lha.CRC16([]byte("123456789")), uint16(0xBB3D))
}

func TestLevel2Comment(t *testing.T) {
	t.Parallel()

	// Build a level 2 header with a filename (0x01) and comment (0x3F) extended header.
	const (
		nameLen = 8  // 1 + len("a.txt") + 2
		cmtLen  = 13 // 1 + len("hello lha2") + 2
		hdrLen  = 26
		total   = hdrLen + nameLen + cmtLen
	)
	var nameExt [nameLen]byte
	nameExt[0] = 0x01
	copy(nameExt[1:], "a.txt")
	binary.LittleEndian.PutUint16(nameExt[nameLen-2:], cmtLen)

	var cmtExt [cmtLen]byte
	cmtExt[0] = 0x3F
	copy(cmtExt[1:], "hello lha2")

	var hdr [hdrLen]byte
	binary.LittleEndian.PutUint16(hdr[0:2], total)
	copy(hdr[2:7], "-lh0-")
	hdr[20] = 2
	binary.LittleEndian.PutUint16(hdr[24:26], nameLen)

	var buf bytes.Buffer
	buf.Write(hdr[:])
	buf.Write(nameExt[:])
	buf.Write(cmtExt[:])
	buf.WriteByte(0)

	got, err := lha.ReadComment(bytes.NewReader(buf.Bytes()))
	be.Err(t, err, nil)
	be.Equal(t, got, "hello lha2")
}

func TestLevel3Comment(t *testing.T) {
	t.Parallel()

	// Build a level 3 header with a filename (0x01) and comment (0x3F) 32-bit extended header.
	const (
		nameLen = 10 // 1 + len("b.txt") + 4
		cmtLen  = 15 // 1 + len("hello lha3") + 4
		hdrLen  = 32
		total   = hdrLen + nameLen + cmtLen
	)
	var nameExt [nameLen]byte
	nameExt[0] = 0x01
	copy(nameExt[1:], "b.txt")
	binary.LittleEndian.PutUint32(nameExt[nameLen-4:], cmtLen)

	var cmtExt [cmtLen]byte
	cmtExt[0] = 0x3F
	copy(cmtExt[1:], "hello lha3")

	var hdr [hdrLen]byte
	hdr[0] = 4 // level 3 word size
	copy(hdr[2:7], "-lh0-")
	hdr[20] = 3
	hdr[23] = byte(lha.UNIX)
	binary.LittleEndian.PutUint32(hdr[24:28], total)
	binary.LittleEndian.PutUint32(hdr[28:32], nameLen)

	var buf bytes.Buffer
	buf.Write(hdr[:])
	buf.Write(nameExt[:])
	buf.Write(cmtExt[:])
	buf.WriteByte(0)

	r, err := lha.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	be.Err(t, err, nil)
	be.Equal(t, r.Comment, "hello lha3")
	be.Equal(t, r.HostOS, lha.UNIX)
	be.Equal(t, r.File[0].Level, byte(3))
	be.Equal(t, r.File[0].HostOS, lha.UNIX)
	be.Equal(t, r.File[0].Name, "b.txt")
	be.Equal(t, r.File[0].Comment, "hello lha3")
}

func TestHostOS(t *testing.T) {
	t.Parallel()

	cases := []struct {
		os   lha.HostOS
		want string
	}{
		{lha.Generic, ""},
		{lha.HostOS(' '), ""},
		{lha.DOS, "MS-DOS"},
		{lha.OS2, "OS/2"},
		{lha.OS9, "OS-9"},
		{lha.OS68K, "OS/68K"},
		{lha.OS386, "OS/386"},
		{lha.Human68k, "Human68k"},
		{lha.UNIX, "UNIX"},
		{lha.CPM, "CP/M"},
		{lha.FLEX, "FLEX"},
		{lha.Mac, "Mac"},
		{lha.Runser, "Runser"},
		{lha.TownsOS, "TownsOS"},
		{lha.XOSK, "XOSK"},
		{lha.Amiga, "Amiga"},
		{lha.Win95, "Windows 95"},
		{lha.WinNT, "Windows NT"},
		{lha.Atari, "Atari"},
		{lha.Java, "Java"},
		{lha.HostOS('?'), "unknown(63)"},
	}
	for _, tc := range cases {
		be.Equal(t, tc.os.String(), tc.want)
	}
}

func TestHostOSHeaders(t *testing.T) {
	t.Parallel()

	// Level 1 header carrying Amiga OS ID ('A').
	const (
		name    = "a.txt"
		baseLen = 22 + len(name) + 5 // fixed prefix + name + CRC(2) + OS(1) + extSize(2)
	)
	var buf bytes.Buffer
	buf.WriteByte(byte(baseLen - 2)) // header length excluding trailing 2 bytes
	buf.WriteByte(0)                 // header checksum (not validated on level 1)
	buf.WriteString("-lh0-")
	var zeros [12]byte // sizes (8) + DOS time/date (4)
	buf.Write(zeros[:])
	buf.WriteByte(0x20) // reserved/attribute
	buf.WriteByte(1)    // level 1
	buf.WriteByte(byte(len(name)))
	buf.WriteString(name)
	buf.Write([]byte{0, 0})        // CRC-16
	buf.WriteByte(byte(lha.Amiga)) // OS ID
	buf.Write([]byte{0, 0})        // extSize = 0
	buf.WriteByte(0)               // EOF marker

	r, err := lha.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	be.Err(t, err, nil)
	be.Equal(t, r.HostOS, lha.Amiga)
	be.Equal(t, r.File[0].Level, byte(1))
	be.Equal(t, r.File[0].HostOS, lha.Amiga)

	// Level 2 header carrying MS-DOS OS ID ('M').
	const (
		nameLen = 8
		hdrLen  = 26
		total   = hdrLen + nameLen
	)
	var hdr [hdrLen]byte
	binary.LittleEndian.PutUint16(hdr[0:2], total)
	copy(hdr[2:7], "-lh0-")
	hdr[20] = 2
	hdr[23] = byte(lha.DOS)
	binary.LittleEndian.PutUint16(hdr[24:26], nameLen)
	var nameExt [nameLen]byte
	nameExt[0] = 0x01
	copy(nameExt[1:], "a.txt")
	var b2 bytes.Buffer
	b2.Write(hdr[:])
	b2.Write(nameExt[:])
	b2.WriteByte(0)

	r2, err := lha.NewReader(bytes.NewReader(b2.Bytes()), int64(b2.Len()))
	be.Err(t, err, nil)
	be.Equal(t, r2.HostOS, lha.DOS)
	be.Equal(t, r2.File[0].HostOS, lha.DOS)
}
