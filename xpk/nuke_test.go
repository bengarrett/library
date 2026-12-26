package xpk_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/bengarrett/library/xpk"
)

// nukeBitWriter builds synthetic XPK-NUKE chunks by interleaving words across
// the four forward bit accumulators in the exact order the decoder refills them.
type nukeBitWriter struct {
	words    []byte
	literals []byte
}

type msbWriter struct {
	owner *nukeBitWriter
	off   int
	buf   uint16
	used  uint
}

type lsbWriter struct {
	owner *nukeBitWriter
	off   int
	buf   uint32
	used  uint
}

func (w *msbWriter) write(val uint32, n uint) {
	for n > 0 {
		if w.used == 0 {
			w.off = len(w.owner.words)
			w.owner.words = append(w.owner.words, 0, 0)
		}
		avail := 16 - w.used
		take := min(n, avail)
		shift := avail - take
		srcShift := n - take
		mask := uint32((1 << take) - 1)
		shifted := ((val >> srcShift) & mask) << shift
		w.buf |= uint16(shifted & math.MaxUint16)
		w.used += take
		n -= take
		binary.BigEndian.PutUint16(w.owner.words[w.off:w.off+2], w.buf)
		if w.used == 16 {
			w.buf = 0
			w.used = 0
		}
	}
}

func (w *lsbWriter) write(val uint32, n uint) {
	for n > 0 {
		if w.used == 0 {
			w.off = len(w.owner.words)
			w.owner.words = append(w.owner.words, 0, 0, 0, 0)
		}
		avail := 32 - w.used
		take := min(n, avail)
		mask := uint32((1 << take) - 1)
		w.buf |= (val & mask) << w.used
		val >>= take
		w.used += take
		n -= take
		binary.BigEndian.PutUint32(w.owner.words[w.off:w.off+4], w.buf)
		if w.used == 32 {
			w.buf = 0
			w.used = 0
		}
	}
}

type nukeEncoder struct {
	bw      *nukeBitWriter
	flags   msbWriter
	pairs   msbWriter
	nibbles lsbWriter
	extra   msbWriter
}

func newNukeEncoder() *nukeEncoder {
	bw := &nukeBitWriter{words: nil, literals: nil}
	return &nukeEncoder{
		bw:      bw,
		flags:   msbWriter{owner: bw, off: 0, buf: 0, used: 0},
		pairs:   msbWriter{owner: bw, off: 0, buf: 0, used: 0},
		nibbles: lsbWriter{owner: bw, off: 0, buf: 0, used: 0},
		extra:   msbWriter{owner: bw, off: 0, buf: 0, used: 0},
	}
}

func (e *nukeEncoder) writeLiterals(data []byte) {
	e.flags.write(0, 1) // literal run follows
	if len(data) == 1 {
		e.flags.write(1, 1)
	} else {
		e.flags.write(0, 1)
		rem := len(data)
		for rem > 4 {
			e.pairs.write(0, 2) // adds 3
			rem -= 3
		}
		e.pairs.write(uint32(5-rem), 2)
	}
	e.bw.literals = append(e.bw.literals, data...)
}

func (e *nukeEncoder) writeMatch(afterLiteral bool, idx, extraVal uint32, extraBits uint, length int) {
	if !afterLiteral {
		e.flags.write(1, 1) // match without preceding literal run
	}
	e.nibbles.write(idx, 4)
	e.extra.write(extraVal, extraBits)
	if idx < 10 {
		return
	}
	if length <= 6 {
		e.pairs.write(uint32(min(max(7-length, 0), 3)), 2)
		return
	}
	e.pairs.write(0, 2)
	rem := length - 6
	for rem > 15 {
		e.nibbles.write(0, 4)
		rem -= 15
	}
	e.nibbles.write(uint32(16-rem), 4)
}

func (e *nukeEncoder) bytes() []byte {
	out := make([]byte, len(e.bw.words)+len(e.bw.literals))
	copy(out, e.bw.words)
	// Literals are stored in reverse at the end of the chunk.
	for i, b := range e.bw.literals {
		out[len(out)-1-i] = b
	}
	return out
}

func TestNuke(t *testing.T) {
	t.Parallel()

	// Exercise single literal, extended multi-literal (>4 bytes), 2-byte match,
	// 3-byte match, 5-byte match, and long overlapping RLE match (>21 bytes).
	enc := newNukeEncoder()
	enc.writeLiterals([]byte("abcdef")) // extended literal run: 6 bytes -> "abcdef"
	enc.writeMatch(true, 0, 6, 4, 2)    // dist 6, len 2 -> "ab"
	enc.writeMatch(false, 4, 8, 4, 3)   // dist 8, len 3 -> "abc"
	enc.writeLiterals([]byte("Z"))      // single literal -> "Z"
	enc.writeMatch(true, 10, 1, 5, 25)  // dist 1 (overlap), len 25 -> 25 x "Z"
	enc.writeMatch(false, 10, 28, 5, 5) // dist 28, len 5 -> "bcZ" + "ZZ" ("bcZZZ")
	want := []byte("abcdefababcZ" + "ZZZZZZZZZZZZZZZZZZZZZZZZZ" + "bcZZZ")

	wantLen := uint32(min(len(want), math.MaxUint32))
	packed := enc.bytes()
	archive := buildTestXPK("NUKE", 0, wantLen, []testChunk{
		{ctype: chunkPack, data: packed, ulen: wantLen},
		{ctype: chunkEnd, data: nil, ulen: 0},
	})

	xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	if xr.Packer != xpk.PackerNuke {
		t.Fatalf("packer = %q, want NUKE", xr.Packer)
	}

	rc, err := xr.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("got %q (%d), want %q (%d)", got, len(got), want, len(want))
	}
}

func TestNukeEmptyChunk(t *testing.T) {
	t.Parallel()
	archive := buildTestXPK("NUKE", flagLong, 0, []testChunk{
		{ctype: chunkPack, data: nil, ulen: 0},
		{ctype: chunkEnd, data: nil, ulen: 0},
	})

	xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	rc, err := xr.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("got %d bytes, want 0", len(got))
	}
}

func TestNukeErrors(t *testing.T) {
	t.Parallel()

	zeroDist := newNukeEncoder()
	zeroDist.writeLiterals([]byte("A"))
	zeroDist.writeMatch(true, 0, 0, 4, 2) // invalid distance 0

	pastStart := newNukeEncoder()
	pastStart.writeLiterals([]byte("AB"))
	pastStart.writeMatch(true, 0, 5, 4, 2) // distance 5 > pos 2

	cases := []struct {
		name   string
		packed []byte
		ulen   uint32
	}{
		{name: "zero distance", packed: zeroDist.bytes(), ulen: 3},
		{name: "distance past start", packed: pastStart.bytes(), ulen: 4},
		{name: "truncated chunk", packed: []byte{0x00, 0x01}, ulen: 16},
		{name: "all zeros match overflow", packed: make([]byte, 32), ulen: 10},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			archive := buildTestXPK("NUKE", 0, tc.ulen, []testChunk{
				{ctype: chunkPack, data: tc.packed, ulen: tc.ulen},
			})
			xr, err := xpk.NewReader(bytes.NewReader(archive), int64(len(archive)))
			if err != nil {
				t.Fatalf("NewReader: %v", err)
			}
			_, err = xr.Open()
			if !errors.Is(err, xpk.ErrCorrupt) {
				t.Errorf("got %v, want %v", err, xpk.ErrCorrupt)
			}
		})
	}
}
