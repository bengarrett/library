//nolint:testpackage // exercises internal adaptive Huffman tree rebuild directly
package dms

import (
	"testing"

	"github.com/nalgeon/be"
)

func encodeDeepSym(d *deep, sym int) []byte {
	var bits []byte
	node := d.parent[sym+deepTreeSize]
	for node != deepRoot {
		p := d.parent[node]
		if d.child[p] == node {
			bits = append(bits, 0)
		} else {
			bits = append(bits, 1)
		}
		node = p
	}
	for i, j := 0, len(bits)-1; i < j; i, j = i+1, j-1 {
		bits[i], bits[j] = bits[j], bits[i]
	}
	return bits
}

type deepBitWriter struct {
	buf []byte
	cur byte
	cnt uint
}

func (w *deepBitWriter) writeBit(b byte) {
	w.cur = (w.cur << 1) | (b & 1)
	w.cnt++
	if w.cnt == 8 {
		w.buf = append(w.buf, w.cur)
		w.cur = 0
		w.cnt = 0
	}
}

func (w *deepBitWriter) writeBits(v uint32, n uint) {
	for i := int(n) - 1; i >= 0; i-- {
		w.writeBit(byte((v >> uint(i)) & 1))
	}
}

func (w *deepBitWriter) bytes() []byte {
	if w.cnt > 0 {
		w.buf = append(w.buf, w.cur<<(8-w.cnt))
		w.cur = 0
		w.cnt = 0
	}
	return w.buf
}

func TestDeepBackReferenceAndRebuild(t *testing.T) {
	t.Parallel()

	enc := newDeep()
	var bw deepBitWriter
	for _, sym := range []int{'A', 'B', 'C', deepByteCount} {
		for _, bit := range encodeDeepSym(enc, sym) {
			bw.writeBit(bit)
		}
		enc.update(sym)
	}
	// Distance code 0 (8 bits), extra 0 (3 bits) -> dist=2 ('A','B','C' -> code 0, extra 2).
	bw.writeBits(0, 8)
	bw.writeBits(2, 3)

	dec := newDeep()
	got, err := dec.unpack(bw.bytes(), 6)
	be.Err(t, err, nil)
	be.Equal(t, string(got), "ABCABC")

	// Force tree rebuild and verify root weight is halved cleanly.
	dec.weight[deepRoot] = deepMaxWeight
	dec.update('A')
	be.True(t, dec.weight[deepRoot] < deepMaxWeight)
}
