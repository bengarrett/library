package lzexe_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/lzexe"
)

type bitWriter struct {
	data []byte
	buf  uint16
	pos  int
	slot int
}

func newBitWriter() *bitWriter {
	return &bitWriter{data: make([]byte, 2), buf: 0, pos: 0, slot: 0}
}

func (w *bitWriter) bit(v uint16) {
	w.buf |= (v & 1) << w.pos
	w.pos++
	if w.pos == 16 {
		binary.LittleEndian.PutUint16(w.data[w.slot:w.slot+2], w.buf)
		w.buf = 0
		w.pos = 0
		w.slot = len(w.data)
		w.data = append(w.data, 0, 0)
	}
}

func (w *bitWriter) raw(b ...byte) {
	w.data = append(w.data, b...)
}

func (w *bitWriter) finish() []byte {
	if w.pos > 0 || w.slot < len(w.data) {
		binary.LittleEndian.PutUint16(w.data[w.slot:w.slot+2], w.buf)
	}
	return w.data
}

func u16(v int) uint16 {
	if v < 0 || v > 0xFFFF {
		panic("out of uint16 range")
	}
	return uint16(v)
}

func makeLZEXE(sig string, comp, relocData, tail []byte, relocOff int) []byte {
	for len(comp)%16 != 0 {
		comp = append(comp, 0)
	}
	hdrSize := 0x20
	stubOff := hdrSize + len(comp)
	stubLen := relocOff + len(relocData)
	out := make([]byte, stubOff+stubLen+len(tail))

	put := binary.LittleEndian.PutUint16
	put(out[0x00:0x02], 0x5A4D)
	put(out[0x08:0x0A], u16(hdrSize/16))
	put(out[0x0C:0x0E], 0xFFFF)
	put(out[0x16:0x18], u16(len(comp)/16))
	copy(out[0x1C:0x20], sig)
	copy(out[hdrSize:], comp)

	put(out[stubOff+0x00:stubOff+0x02], 0x0100)
	put(out[stubOff+0x02:stubOff+0x04], 0x0000)
	put(out[stubOff+0x04:stubOff+0x06], 0x0200)
	put(out[stubOff+0x06:stubOff+0x08], 0x0010)
	put(out[stubOff+0x08:stubOff+0x0A], u16(len(comp)/16))
	put(out[stubOff+0x0A:stubOff+0x0C], 0x0004)
	put(out[stubOff+0x0C:stubOff+0x0E], u16(stubLen))

	copy(out[stubOff+relocOff:], relocData)
	copy(out[stubOff+stubLen:], tail)
	return out
}

func sampleLZ91() []byte {
	bw := newBitWriter()
	for _, ch := range []byte("ABCD") {
		bw.bit(1)
		bw.raw(ch)
	}
	// Short match: len=2, dist=-4 -> "AB"
	bw.bit(0)
	bw.bit(0)
	bw.bit(0)
	bw.bit(0)
	bw.raw(252)
	// Long match: len=4, dist=-6 -> "ABCD"
	bw.bit(0)
	bw.bit(1)
	bw.raw(0xFA, 0xFA)
	// EOF
	bw.bit(0)
	bw.bit(1)
	bw.raw(0, 0, 0)

	relocData := []byte{0x10, 0x00, 0x05, 0x00, 0x00, 0x01, 0x00}
	return makeLZEXE("LZ91", bw.finish(), relocData, []byte("OVERLAY!"), 0x158)
}

func TestIsEXE(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data []byte
		want bool
	}{
		{"lz09", append(append([]byte("MZ"), make([]byte, 0x1A)...), "LZ09"...), true},
		{"lz91", append(append([]byte("MZ"), make([]byte, 0x1A)...), "LZ91"...), true},
		{"plain mz", append(append([]byte("MZ"), make([]byte, 0x1A)...), "XXXX"...), false},
		{"short", []byte("MZ"), false},
		{"not mz", append(append([]byte("XX"), make([]byte, 0x1A)...), "LZ91"...), false},
	}
	for _, tc := range cases {
		if got := lzexe.IsEXE(tc.data); got != tc.want {
			t.Errorf("%s: IsEXE() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDecompressLZ91(t *testing.T) {
	t.Parallel()

	packed := sampleLZ91()
	out, err := lzexe.Decompress(packed)
	if err != nil {
		t.Fatalf("Decompress: %v", err)
	}
	if string(out[0:2]) != "MZ" {
		t.Fatalf("magic = %q, want MZ", out[0:2])
	}
	if got := binary.LittleEndian.Uint16(out[0x06:0x08]); got != 2 {
		t.Fatalf("crlc = %d, want 2", got)
	}
	if got := binary.LittleEndian.Uint16(out[0x1C:0x1E]); got != 0x0010 {
		t.Fatalf("reloc[0].off = %#x, want 0x10", got)
	}
	if got := binary.LittleEndian.Uint16(out[0x20:0x22]); got != 0x0015 {
		t.Fatalf("reloc[1].off = %#x, want 0x15", got)
	}
	hdrSize := int(binary.LittleEndian.Uint16(out[0x08:0x0A])) * 16
	if got := string(out[hdrSize : hdrSize+10]); got != "ABCDABABCD" {
		t.Fatalf("code = %q, want ABCDABABCD", got)
	}
	if got := string(out[hdrSize+10:]); got != "OVERLAY!" {
		t.Fatalf("tail = %q, want OVERLAY!", got)
	}

	fromRead, err := lzexe.Read(bytes.NewReader(packed))
	if err != nil || !bytes.Equal(fromRead, out) {
		t.Fatalf("Read mismatch: %v", err)
	}
	p := filepath.Join(t.TempDir(), "test.exe")
	writeErr := os.WriteFile(p, packed, 0o600)
	if writeErr != nil {
		t.Fatalf("WriteFile: %v", writeErr)
	}
	fromOpen, err := lzexe.Open(p)
	if err != nil || !bytes.Equal(fromOpen, out) {
		t.Fatalf("Open mismatch: %v", err)
	}
}

func TestDecompressLZ09(t *testing.T) {
	t.Parallel()

	bw := newBitWriter()
	bw.bit(1)
	bw.raw('H')
	bw.bit(1)
	bw.raw('I')
	bw.bit(0)
	bw.bit(1)
	bw.raw(0, 0, 0)

	var relocData []byte
	relocData = binary.LittleEndian.AppendUint16(relocData, 1)
	relocData = binary.LittleEndian.AppendUint16(relocData, 0x0042)
	for range 15 {
		relocData = binary.LittleEndian.AppendUint16(relocData, 0)
	}

	packed := makeLZEXE("LZ09", bw.finish(), relocData, nil, 0x19D)
	out, err := lzexe.Decompress(packed)
	if err != nil {
		t.Fatalf("Decompress LZ09: %v", err)
	}
	if got := binary.LittleEndian.Uint16(out[0x06:0x08]); got != 1 {
		t.Fatalf("crlc = %d, want 1", got)
	}
	if got := binary.LittleEndian.Uint16(out[0x1C:0x1E]); got != 0x0042 {
		t.Fatalf("reloc[0].off = %#x, want 0x42", got)
	}
	hdrSize := int(binary.LittleEndian.Uint16(out[0x08:0x0A])) * 16
	if got := string(out[hdrSize:]); got != "HI" {
		t.Fatalf("code = %q, want HI", got)
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()

	_, err := lzexe.Decompress([]byte("not an exe"))
	if !errors.Is(err, lzexe.ErrFormat) {
		t.Fatalf("non-exe err = %v, want ErrFormat", err)
	}
	trunc := append(append([]byte("MZ"), make([]byte, 0x1A)...), "LZ91"...)
	binary.LittleEndian.PutUint16(trunc[0x08:0x0A], 2)
	_, err = lzexe.Decompress(trunc)
	if !errors.Is(err, lzexe.ErrTruncated) {
		t.Fatalf("truncated err = %v, want ErrTruncated", err)
	}
}
