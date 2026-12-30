package scrunch_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/scrunch"
)

type bitWriter struct {
	data    []byte
	pos     int
	pending int
}

func (w *bitWriter) writeBit(bit byte) {
	if w.pending == 0 {
		w.pos = len(w.data)
		w.data = append(w.data, 0)
		// First byte carries 7 data bits plus a sentinel 1 in the LSB.
		if w.pos == 0 {
			w.data[0] = 1
			w.pending = 7
		} else {
			w.pending = 8
		}
	}
	shift := w.pending - 1
	if w.pos == 0 {
		shift = w.pending
	}
	if bit != 0 {
		w.data[w.pos] |= 1 << shift
	}
	w.pending--
}

func (w *bitWriter) writeBits(code uint32, width int) {
	for i := width - 1; i >= 0; i-- {
		w.writeBit(byte((code >> i) & 1))
	}
}

func (w *bitWriter) writeNumber(start, target uint16) {
	step := uint16(2)
	value := start
	for target >= value+(step<<1) {
		w.writeBit(1)
		step <<= 1
		value += step
		step <<= 1
	}
	w.writeBit(0)
	rem := target - value
	for step != 0 {
		if rem&step != 0 {
			w.writeBit(1)
			rem -= step
		} else {
			w.writeBit(0)
		}
		step >>= 1
	}
}

type synthCode struct {
	bits  uint32
	width int
}

func buildSynthSCRNCH(lengths [257]byte, stream, out []byte) []byte {
	buf := make([]byte, 0x1FF+len(stream))
	buf[0] = 0xEB
	buf[1] = 0x13
	copy(buf[2:6], "sCef")
	buf[6] = 0xFE
	buf[7] = 0x02
	copy(buf[8:], "TEST.COM\x00")

	for sym, length := range lengths {
		idx := 0x5A + (sym >> 1)
		if sym&1 == 0 {
			buf[idx] |= length << 4
		} else {
			buf[idx] |= length & 0x0F
		}
	}

	escIdx := 0
	for target := byte(0); target < lengths[256]; target++ {
		for sym := range 256 {
			if lengths[sym] == target {
				escIdx++
			}
		}
	}
	for sym := range 256 {
		if lengths[sym] == lengths[256] {
			escIdx++
		}
	}

	var sum uint16
	for _, b := range out {
		sum += uint16(b)
	}

	binary.LittleEndian.PutUint16(buf[0x150:0x152], testU16(escIdx))
	binary.LittleEndian.PutUint16(buf[0x15B:0x15D], testU16(0x0100+len(out)))
	binary.LittleEndian.PutUint16(buf[0x18F:0x191], testU16(len(out)))
	binary.LittleEndian.PutUint16(buf[0x19A:0x19C], sum)
	copy(buf[0x1FF:], stream)
	return buf
}

func makeSynthLengths() ([257]byte, map[int]synthCode) {
	// Exact Kraft sum for 257 symbols: 255 literals at 8 bits, 2 symbols (255 + escape) at 9 bits.
	var lengths [257]byte
	for i := range 255 {
		lengths[i] = 7 // actual bit length = 8
	}
	lengths[255] = 8 // actual bit length = 9
	lengths[256] = 8 // actual bit length = 9 (escape)

	codes := make(map[int]synthCode, 257)
	code := uint32(0)
	for i := range 255 {
		codes[i] = synthCode{bits: code, width: 8}
		code++
	}
	code <<= 1
	codes[255] = synthCode{bits: code, width: 9}
	codes[256] = synthCode{bits: code + 1, width: 9}
	return lengths, codes
}

func testU16(v int) uint16 {
	if v < 0 {
		return 0
	}
	if v > 0xFFFF {
		return 0xFFFF
	}
	return uint16(v)
}

func TestDecompressLiteralsAndMatch(t *testing.T) {
	lengths, codes := makeSynthLengths()
	want := []byte("HELLO-HELLO-WORLD-HELLO-!")

	var w bitWriter
	writeLit := func(b byte) {
		c := codes[int(b)]
		w.writeBits(c.bits, c.width)
	}
	for _, b := range []byte("HELLO-") {
		writeLit(b)
	}
	// Backreference: copy 6 bytes from distance 6 ("HELLO-").
	esc := codes[256]
	w.writeBits(esc.bits, esc.width)
	w.writeNumber(2, 6)
	w.writeNumber(6, 6)
	for _, b := range []byte("WORLD-") {
		writeLit(b)
	}
	// Multi-step distance match: copy 6 bytes from distance 18 ("HELLO-").
	w.writeBits(esc.bits, esc.width)
	w.writeNumber(2, 6)
	w.writeNumber(6, 18)
	writeLit('!')

	packed := buildSynthSCRNCH(lengths, w.data, want)
	if !scrunch.IsEXE(packed) {
		t.Fatal("IsEXE returned false for valid synthetic SCRNCH file")
	}
	name, err := scrunch.Name(packed)
	if err != nil {
		t.Fatalf("Name failed: %v", err)
	}
	if name != "TEST.COM" {
		t.Fatalf("Name got %q, want %q", name, "TEST.COM")
	}
	got, err := scrunch.Decompress(packed)
	if err != nil {
		t.Fatalf("Decompress failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestOpenAndRead(t *testing.T) {
	lengths, codes := makeSynthLengths()
	want := []byte("OPEN-READ-TEST")
	var w bitWriter
	for _, b := range want {
		c := codes[int(b)]
		w.writeBits(c.bits, c.width)
	}
	packed := buildSynthSCRNCH(lengths, w.data, want)

	path := filepath.Join(t.TempDir(), "SAMPLE.COM")
	err := os.WriteFile(path, packed, 0o600)
	if err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	got, err := scrunch.Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	got, err = scrunch.Read(bytes.NewReader(packed))
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestDecompressErrors(t *testing.T) {
	lengths, codes := makeSynthLengths()
	want := []byte("ERROR-TEST")
	var w bitWriter
	for _, b := range want {
		c := codes[int(b)]
		w.writeBits(c.bits, c.width)
	}
	packed := buildSynthSCRNCH(lengths, w.data, want)

	if scrunch.IsEXE([]byte("not scrunch")) {
		t.Fatal("IsEXE returned true for non-SCRNCH data")
	}

	// Unsupported variant tag (Write Mode COM).
	unsupported := bytes.Clone(packed)
	copy(unsupported[2:6], "sCwf")
	_, err := scrunch.Decompress(unsupported)
	if !errors.Is(err, scrunch.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported, got %v", err)
	}

	// Bad checksum.
	badSum := bytes.Clone(packed)
	badSum[0x19A] ^= 0xFF
	_, err = scrunch.Decompress(badSum)
	if !errors.Is(err, scrunch.ErrChecksum) {
		t.Fatalf("expected ErrChecksum, got %v", err)
	}

	// Mismatched end address.
	badEnd := bytes.Clone(packed)
	badEnd[0x15B] ^= 0x01
	_, err = scrunch.Decompress(badEnd)
	if !errors.Is(err, scrunch.ErrFormat) {
		t.Fatalf("expected ErrFormat for bad end address, got %v", err)
	}

	// Mismatched escape index.
	badEsc := bytes.Clone(packed)
	badEsc[0x150] ^= 0x01
	_, err = scrunch.Decompress(badEsc)
	if !errors.Is(err, scrunch.ErrFormat) {
		t.Fatalf("expected ErrFormat for bad escape index, got %v", err)
	}

	// Truncated header / payload.
	_, err = scrunch.Decompress(packed[:0x100])
	if !errors.Is(err, scrunch.ErrTruncated) {
		t.Fatalf("expected ErrTruncated for short file, got %v", err)
	}
	_, err = scrunch.Decompress(packed[:0x201])
	if !errors.Is(err, scrunch.ErrTruncated) {
		t.Fatalf("expected ErrTruncated for short bitstream, got %v", err)
	}
}

func TestNameUnterminated(t *testing.T) {
	lengths, codes := makeSynthLengths()
	want := []byte("NAME-TEST")
	var w bitWriter
	for _, b := range want {
		c := codes[int(b)]
		w.writeBits(c.bits, c.width)
	}
	packed := buildSynthSCRNCH(lengths, w.data, want)
	for i := 0x08; i < 0x15; i++ {
		packed[i] = 'X'
	}
	_, err := scrunch.Name(packed)
	if !errors.Is(err, scrunch.ErrFormat) {
		t.Fatalf("expected ErrFormat for unterminated name, got %v", err)
	}
}
