package szdd_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/bengarrett/library/szdd"
	"github.com/nalgeon/be"
)

func buildSZDD(missingChar byte, uncompSize uint32, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("SZDD\x88\xf0\x27\x33")
	buf.WriteByte('A')
	buf.WriteByte(missingChar)
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uncompSize)
	buf.Write(sz[:])
	buf.Write(payload)
	return buf.Bytes()
}

func TestDecompressLiterals(t *testing.T) {
	t.Parallel()

	// Control byte 0xFF = 8 literals: "HELLO!!!"
	raw := buildSZDD('T', 8, []byte{0xFF, 'H', 'E', 'L', 'L', 'O', '!', '!', '!'})
	r, err := szdd.NewReader(bytes.NewReader(raw))
	be.Err(t, err, nil)
	be.Equal(t, r.MissingChar, byte('T'))
	be.Equal(t, r.Size, uint32(8))

	got, err := io.ReadAll(r)
	be.Err(t, err, nil)
	be.Equal(t, string(got), "HELLO!!!")
}

func TestDecompressMatch(t *testing.T) {
	t.Parallel()

	// Control byte 0x07 (bits 0,1,2 = literals "ABC", bit 3 = match at initPos 0xFF0 len 6 = "ABCABC"):
	// offset 0xFF0 -> b0=0xF0, b1=(0x0F<<4)|(6-3)=0xF3
	payload := []byte{0x07, 'A', 'B', 'C', 0xF0, 0xF3}
	raw := buildSZDD('S', 9, payload)

	got, err := szdd.Decompress(raw)
	be.Err(t, err, nil)
	be.Equal(t, string(got), "ABCABCABC")
}

func TestChunkedRead(t *testing.T) {
	t.Parallel()

	// Match from pre-filled space window (offset 0, len 5 = "     ") + literals "OK"
	// Control byte: bit 0 = 0 (match), bits 1,2 = 1 (literals) -> 0x06
	// offset 0x000, len 5 -> b0=0x00, b1=0x02
	raw := buildSZDD(0, 7, []byte{0x06, 0x00, 0x02, 'O', 'K'})
	r, err := szdd.NewReader(bytes.NewReader(raw))
	be.Err(t, err, nil)

	var out []byte
	buf := make([]byte, 2)
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if errors.Is(err, io.EOF) {
			break
		}
		be.Err(t, err, nil)
	}
	be.Equal(t, string(out), "     OK")
}

func TestErrors(t *testing.T) {
	t.Parallel()

	t.Run("truncated header", func(t *testing.T) {
		t.Parallel()
		_, err := szdd.NewReader(bytes.NewReader([]byte("SZDD")))
		be.True(t, err != nil)
	})

	t.Run("bad magic", func(t *testing.T) {
		t.Parallel()
		_, err := szdd.NewReader(bytes.NewReader(make([]byte, 14)))
		be.Err(t, err, szdd.ErrFormat)
	})

	t.Run("bad mode", func(t *testing.T) {
		t.Parallel()
		raw := buildSZDD(0, 0, nil)
		raw[8] = 'B'
		_, err := szdd.NewReader(bytes.NewReader(raw))
		be.Err(t, err, szdd.ErrFormat)
	})

	t.Run("truncated stream", func(t *testing.T) {
		t.Parallel()
		raw := buildSZDD(0, 10, []byte{0xFF, 'A', 'B'})
		_, err := szdd.Decompress(raw)
		be.Err(t, err, szdd.ErrCorrupt)
	})
}

func TestMultiBlockAndEmpty(t *testing.T) {
	t.Parallel()

	// Two control bytes: 8 literals ("12345678") + 2 literals ("90").
	payload := []byte{0xFF, '1', '2', '3', '4', '5', '6', '7', '8', 0x03, '9', '0'}
	raw := buildSZDD(0, 10, payload)
	got, err := szdd.Decompress(raw)
	be.Err(t, err, nil)
	be.Equal(t, string(got), "1234567890")

	empty := buildSZDD(0, 0, nil)
	got, err = szdd.Decompress(empty)
	be.Err(t, err, nil)
	be.Equal(t, len(got), 0)
}
