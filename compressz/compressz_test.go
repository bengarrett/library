package compressz_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/compressz"
	"github.com/nalgeon/be"
)

type bitWriter struct {
	out   []byte
	buf   uint32
	nbits int
	group int
}

func (w *bitWriter) writeCode(code uint32, width int) {
	w.buf |= code << w.nbits
	w.nbits += width
	for w.nbits >= 8 {
		w.out = append(w.out, byte(w.buf&0xFF))
		w.buf >>= 8
		w.nbits -= 8
	}
	w.group = (w.group + 1) % 8
}

func (w *bitWriter) alignGroup(width int) {
	if w.group == 0 {
		return
	}
	for w.group != 0 {
		w.writeCode(0, width)
	}
}

func (w *bitWriter) flush() []byte {
	if w.nbits > 0 {
		w.out = append(w.out, byte(w.buf&0xFF))
		w.buf = 0
		w.nbits = 0
	}
	return w.out
}

func makeZHeader(maxBits byte, blockMode bool) []byte {
	flags := maxBits
	if blockMode {
		flags |= 0x80
	}
	return []byte{0x1F, 0x9D, flags}
}

func TestNewReader(t *testing.T) {
	t.Parallel()

	// Encode "ABABAB" in block mode (firstCode = 257):
	// 'A' (65) -> out "A"
	// 'B' (66) -> out "B", dict[257] = "AB"
	// 257      -> out "AB", dict[258] = "BA"
	// 257      -> out "AB", dict[259] = "ABA"
	var bw bitWriter
	bw.writeCode('A', 9)
	bw.writeCode('B', 9)
	bw.writeCode(257, 9)
	bw.writeCode(257, 9)

	raw := append(makeZHeader(12, true), bw.flush()...)
	r, err := compressz.NewReader(bytes.NewReader(raw))
	be.Err(t, err, nil)
	be.True(t, r.BlockMode)
	be.Equal(t, r.MaxBits, 12)

	out, err := io.ReadAll(r)
	be.Err(t, err, nil)
	be.Equal(t, string(out), "ABABAB")
}

func TestDecompressNonBlock(t *testing.T) {
	t.Parallel()

	// Non-block mode: firstCode = 256 (no clear code).
	// 'H', 'I', 256 ("HI") -> "HIHI"
	var bw bitWriter
	bw.writeCode('H', 9)
	bw.writeCode('I', 9)
	bw.writeCode(256, 9)

	raw := append(makeZHeader(9, false), bw.flush()...)
	out, err := compressz.Decompress(raw)
	be.Err(t, err, nil)
	be.Equal(t, string(out), "HIHI")
}

func TestKwKwK(t *testing.T) {
	t.Parallel()

	// Block mode (firstCode = 257):
	// 'A' -> "A"
	// 257 (nextCode == 257, KwKwK) -> "AA", dict[257] = "AA"
	// 258 (nextCode == 258, KwKwK) -> "AAA", dict[258] = "AAA"
	var bw bitWriter
	bw.writeCode('A', 9)
	bw.writeCode(257, 9)
	bw.writeCode(258, 9)

	raw := append(makeZHeader(12, true), bw.flush()...)
	out, err := compressz.Decompress(raw)
	be.Err(t, err, nil)
	be.Equal(t, string(out), "AAAAAA")
}

func TestClearCodeReset(t *testing.T) {
	t.Parallel()

	// Emit "AB", then clear code 256 (aligns to 8-code group), then "CD".
	var bw bitWriter
	bw.writeCode('A', 9)
	bw.writeCode('B', 9)
	bw.writeCode(256, 9)
	bw.alignGroup(9)
	bw.writeCode('C', 9)
	bw.writeCode('D', 9)

	raw := append(makeZHeader(12, true), bw.flush()...)
	out, err := compressz.Decompress(raw)
	be.Err(t, err, nil)
	be.Equal(t, string(out), "ABCD")
}

func TestWidthGrowth(t *testing.T) {
	t.Parallel()

	// Fill 9-bit table in block mode (firstCode = 257..511 = 255 entries).
	// Writing 256 literals populates codes 257..511 (255 entries, nextCode hits 512),
	// triggering group alignment and switching to 10-bit codes.
	var bw bitWriter
	want := make([]byte, 0, 258)
	for i := range 256 {
		b := byte(i)
		bw.writeCode(uint32(b), 9)
		want = append(want, b)
	}
	bw.alignGroup(9)
	// Emit 10-bit code 257 (which is {0, 1}).
	bw.writeCode(257, 10)
	want = append(want, 0, 1)

	raw := append(makeZHeader(12, true), bw.flush()...)
	out, err := compressz.Decompress(raw)
	be.Err(t, err, nil)
	be.Equal(t, out, want)
}

func TestEmptyPayload(t *testing.T) {
	t.Parallel()

	out, err := compressz.Decompress(makeZHeader(12, true))
	be.Err(t, err, nil)
	be.Equal(t, len(out), 0)
}

func TestInvalidHeader(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"short", []byte{0x1F, 0x9D}},
		{"bad magic", []byte{0x1F, 0x8B, 0x90}},
		{"bits too low", []byte{0x1F, 0x9D, 0x88}},
		{"bits too high", []byte{0x1F, 0x9D, 0x91}},
		{"reserved bits", []byte{0x1F, 0x9D, 0xA0 | 12}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := compressz.Decompress(tc.data)
			be.Err(t, err, compressz.ErrFormat)
		})
	}
}

func TestCorruptCode(t *testing.T) {
	t.Parallel()

	// Emit out-of-range code 300 when nextCode is 257.
	var bw bitWriter
	bw.writeCode('A', 9)
	bw.writeCode(300, 9)

	raw := append(makeZHeader(12, true), bw.flush()...)
	_, err := compressz.Decompress(raw)
	be.Err(t, err, compressz.ErrCorrupt)
}

func TestFixture(t *testing.T) {
	t.Parallel()

	f, err := os.Open(filepath.Join("..", "testdata", "TESTDAT3.TXT.Z"))
	be.Err(t, err, nil)
	defer f.Close()

	r, err := compressz.NewReader(f)
	be.Err(t, err, nil)
	be.True(t, r.BlockMode)
	be.Equal(t, r.MaxBits, 16)

	got, err := io.ReadAll(r)
	be.Err(t, err, nil)

	want, err := os.ReadFile(filepath.Join("..", "testdata", "TESTDAT3.TXT"))
	be.Err(t, err, nil)
	be.Equal(t, got, want)
}

func BenchmarkDecompress(b *testing.B) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "TESTDAT3.TXT.Z"))
	if err != nil {
		b.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "testdata", "TESTDAT3.TXT"))
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(want)))
	b.ReportAllocs()

	for b.Loop() {
		_, dErr := compressz.Decompress(raw)
		if dErr != nil {
			b.Fatal(dErr)
		}
	}
}
