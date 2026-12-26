//nolint:gochecknoinits,gochecknoglobals
package lha

import (
	"io"

	"github.com/bengarrett/library/internal/lzh"
)

const (
	// Sliding window.
	winSize  = 4096        // sliding window size in bytes
	winMask  = winSize - 1 // mask for wrapping window indices
	literals = 256         // number of single-byte literal symbols

	// Adaptive Huffman tree.
	numChars = 314            // 256 literals + 58 match lengths
	treeSize = 2*numChars - 1 // total nodes in the adaptive Huffman tree
	treeRoot = treeSize - 1   // root node index
	maxFreq  = 0x8000         // frequency limit before rebuilding the tree

	// Position decoding.
	byteBits = 8    // bits per byte
	posShift = 6    // shift for high position bits
	posMask  = 0x3F // mask for low 6 position bits
	lenBias  = 2    // adjustment for extra position bits
)

var (
	posCodes [256]byte // LZHUF position code lookup table
	posLens  [256]byte // LZHUF position code bit-length table
)

func init() {
	// Populate posCodes and posLens from the standard LZHUF 64-entry prefix table.
	prefixes := [64]byte{
		3, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6,
		6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7,
		7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
		8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
	}
	var idx int
	for symbol, l := range prefixes {
		count := 1 << (byteBits - l)
		for range count {
			posCodes[idx] = byte(symbol)
			posLens[idx] = l
			idx++
		}
	}
}

// lh1Tree holds the adaptive Huffman tree for LHarc method lh1.
type lh1Tree struct {
	freq   [treeSize + 1]uint16     // symbol and internal node frequencies
	parent [treeSize + numChars]int // parent index for each node and leaf
	child  [treeSize]int            // first child index for internal nodes
}

// newTree initializes the adaptive Huffman tree with uniform frequencies.
func newTree() *lh1Tree {
	var t lh1Tree
	for i := range numChars {
		t.freq[i] = 1
		t.child[i] = i + treeSize
		t.parent[i+treeSize] = i
	}
	i := 0
	for j := numChars; j <= treeRoot; j++ {
		t.freq[j] = t.freq[i] + t.freq[i+1]
		t.child[j] = i
		t.parent[i] = j
		t.parent[i+1] = j
		i += 2
	}
	t.freq[treeSize] = 0xFFFF
	t.parent[treeRoot] = 0
	return &t
}

// rebuild halves symbol counts and rebuilds the tree to keep them from overflowing.
func (t *lh1Tree) rebuild() {
	// Halve counts for leaf symbols and pack them at the front.
	dst := 0
	for i := range treeSize {
		if t.child[i] >= treeSize {
			t.freq[dst] = (t.freq[i] + 1) >> 1
			t.child[dst] = t.child[i]
			dst++
		}
	}

	// Pair up nodes to build internal nodes in sorted count order.
	pair := 0
	for node := numChars; node < treeSize; node++ {
		sum := t.freq[pair] + t.freq[pair+1]
		t.freq[node] = sum

		pos := node - 1
		for sum < t.freq[pos] {
			pos--
		}
		pos++

		copy(t.freq[pos+1:node+1], t.freq[pos:node])
		t.freq[pos] = sum
		copy(t.child[pos+1:node+1], t.child[pos:node])
		t.child[pos] = pair
		pair += 2
	}

	// Reconnect parent links for every node.
	for i := range treeSize {
		child := t.child[i]
		if child >= treeSize {
			t.parent[child] = i
		} else {
			t.parent[child] = i
			t.parent[child+1] = i
		}
	}
}

// update increments the count for symbol and moves nodes to keep counts sorted.
func (t *lh1Tree) update(symbol int) {
	if t.freq[treeRoot] == maxFreq {
		t.rebuild()
	}
	node := t.parent[symbol+treeSize]
	for {
		t.freq[node]++
		count := t.freq[node]
		swap := node + 1
		if count <= t.freq[swap] {
			node = t.parent[node]
			if node == 0 {
				break
			}
			continue
		}

		for count > t.freq[swap+1] {
			swap++
		}
		t.freq[node] = t.freq[swap]
		t.freq[swap] = count

		childA := t.child[node]
		t.parent[childA] = swap
		if childA < treeSize {
			t.parent[childA+1] = swap
		}

		childB := t.child[swap]
		t.child[swap] = childA

		t.parent[childB] = node
		if childB < treeSize {
			t.parent[childB+1] = node
		}
		t.child[node] = childB
		node = t.parent[swap]
		if node == 0 {
			break
		}
	}
}

// decode reads the next literal or length symbol from br and updates the tree.
func (t *lh1Tree) decode(br *lzh.BitReader) int {
	symbol := t.child[treeRoot]
	for symbol < treeSize {
		symbol += int(br.Read(1))
		symbol = t.child[symbol]
	}
	symbol -= treeSize
	t.update(symbol)
	return symbol
}

// decodePos decodes a 12-bit match distance using the LZHUF prefix tables.
func decodePos(br *lzh.BitReader) int {
	bits := br.Read(byteBits)
	high := int(posCodes[bits]) << posShift
	extra := uint(posLens[bits]) - lenBias
	for range extra {
		bits = (bits << 1) | br.Read(1)
	}
	return high | int(bits&posMask)
}

// decodeLH1 decompresses an LHA method lh1 stream of expected output length size.
func decodeLH1(r io.Reader, size int) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}

	window := make([]byte, winSize)
	for i := range window {
		window[i] = ' '
	}
	pos := 0

	br := lzh.NewBitReader(r)
	tree := newTree()
	out := make([]byte, 0, min(size, preCap))

	for len(out) < size {
		symbol := tree.decode(br)
		if br.PastEOF() {
			return nil, io.ErrUnexpectedEOF
		}
		if symbol >= 0 && symbol < literals {
			b := byte(symbol)
			out = append(out, b)
			window[pos] = b
			pos = (pos + 1) & winMask
			continue
		}

		distance := decodePos(br)
		if br.PastEOF() {
			return nil, io.ErrUnexpectedEOF
		}
		length := symbol - literals + threshold
		for range length {
			if len(out) >= size {
				break
			}
			b := window[(pos-distance-1)&winMask]
			out = append(out, b)
			window[pos] = b
			pos = (pos + 1) & winMask
		}
	}

	return out, nil
}
