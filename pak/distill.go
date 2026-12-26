//nolint:gochecknoglobals
package pak

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"sync"
)

const (
	distillMaxNodes = 0x274 // maximum number of nodes in the main Huffman tree
	distillMinNodes = 2     // minimum nodes required for a valid tree
	distillMaxDepth = 64    // maximum traversal depth when decoding a symbol
	distillMaxBits  = 16    // maximum bit width for packed tree node values
	distillBias     = 0x3c  // output offset bias for extra distance bits
	distillMinMatch = 3     // shortest match length encoded by back-references
)

// offsetNode is a node in the fixed Huffman tree for match distances.
type offsetNode struct {
	child [2]int16
	sym   int16
}

// huffTree builds the fixed Huffman tree for decoding match distances.
var huffTree = sync.OnceValue(func() []offsetNode {
	lengths := [64]byte{
		3, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6,
		6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7,
		7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
		8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
	}
	codes := [64]byte{
		0x00, 0x02, 0x04, 0x0c, 0x01, 0x06, 0x0a, 0x0e,
		0x11, 0x16, 0x1a, 0x1e, 0x05, 0x09, 0x0d, 0x15,
		0x19, 0x1d, 0x25, 0x29, 0x2d, 0x35, 0x39, 0x3d,
		0x03, 0x07, 0x0b, 0x13, 0x17, 0x1b, 0x23, 0x27,
		0x2b, 0x33, 0x37, 0x3b, 0x43, 0x47, 0x4b, 0x53,
		0x57, 0x5b, 0x63, 0x67, 0x6b, 0x73, 0x77, 0x7b,
		0x0f, 0x1f, 0x2f, 0x3f, 0x4f, 0x5f, 0x6f, 0x7f,
		0x8f, 0x9f, 0xaf, 0xbf, 0xcf, 0xdf, 0xef, 0xff,
	}

	nodes := []offsetNode{{child: [2]int16{-1, -1}, sym: -1}}
	for symbol, l := range lengths {
		nodes = insertOffset(nodes, int16(symbol), codes[symbol], l)
	}
	return nodes
})

// insertOffset inserts a single symbol code into the fixed offset Huffman tree.
func insertOffset(nodes []offsetNode, symbol int16, code, length byte) []offsetNode {
	cur := 0
	for i := range length {
		bit := (code >> i) & 1
		if nodes[cur].child[bit] < 0 {
			n := len(nodes)
			if n > math.MaxInt16 {
				return nodes
			}
			nodes[cur].child[bit] = int16(n)
			nodes = append(nodes, offsetNode{child: [2]int16{-1, -1}, sym: -1})
		}
		cur = int(nodes[cur].child[bit])
	}
	nodes[cur].sym = symbol
	return nodes
}

// decodeOffset decodes a match distance symbol using the fixed offset tree.
func decodeOffset(br *bitReader) (int, error) {
	nodes := huffTree()
	cur := 0
	for nodes[cur].sym < 0 {
		bit, err := br.read(1)
		if err != nil {
			return 0, err
		}
		next := nodes[cur].child[bit]
		if next < 0 {
			return 0, ErrCorrupt
		}
		cur = int(next)
	}
	return int(nodes[cur].sym), nil
}

// decodeMain decodes the next literal, EOF, or length symbol from tree.
func decodeMain(br *bitReader, tree []uint16) (int, error) {
	numNodes := len(tree)
	cur := numNodes - distillMinNodes
	for range distillMaxDepth {
		if cur >= numNodes {
			return cur - numNodes, nil
		}
		if cur+1 >= numNodes {
			return 0, ErrCorrupt
		}
		bit, err := br.read(1)
		if err != nil {
			return 0, err
		}
		cur = int(tree[cur+int(bit)])
	}
	return 0, ErrCorrupt
}

// extraBits returns the number of extra distance bits for output position pos.
func extraBits(pos int) uint {
	const (
		step7 = 0x1000 - distillBias
		step6 = 0x800 - distillBias
		step5 = 0x400 - distillBias
		step4 = 0x200 - distillBias
		step3 = 0x100 - distillBias
		step2 = 0x80 - distillBias
		step1 = 0x40 - distillBias
		bits7 = 7
		bits6 = 6
		bits5 = 5
		bits4 = 4
		bits3 = 3
		bits2 = 2
	)
	switch {
	case pos >= step7:
		return bits7
	case pos >= step6:
		return bits6
	case pos >= step5:
		return bits5
	case pos >= step4:
		return bits4
	case pos >= step3:
		return bits3
	case pos >= step2:
		return bits2
	case pos >= step1:
		return 1
	default:
		return 0
	}
}

// readTree reads the Distilled header and main Huffman tree from buf.
func readTree(buf *bufio.Reader) (*bitReader, []uint16, error) {
	var numNodes uint16
	err := binary.Read(buf, binary.LittleEndian, &numNodes)
	if err != nil {
		return nil, nil, fmt.Errorf(format, "distill read nodes", err)
	}
	codeLen, err := buf.ReadByte()
	if err != nil {
		return nil, nil, fmt.Errorf(format, "distill read code len", err)
	}
	if numNodes < distillMinNodes || numNodes > distillMaxNodes || codeLen == 0 || codeLen > distillMaxBits {
		return nil, nil, ErrCorrupt
	}

	br := &bitReader{r: buf, buf: 0, n: 0}
	tree := make([]uint16, numNodes)
	for i := range tree {
		v, err := br.read(uint(codeLen))
		if err != nil {
			return nil, nil, err
		}
		tree[i] = v
	}
	return br, tree, nil
}

// undistill decompresses NoGate PAK method 11 Distilled data.
func undistill(r io.Reader) ([]byte, error) {
	br, tree, err := readTree(bufio.NewReader(r))
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	for {
		symbol, err := decodeMain(br, tree)
		if err != nil {
			return nil, err
		}
		if symbol >= 0 && symbol < literalLimit {
			out.WriteByte(byte(symbol))
			continue
		}
		if symbol == eofCode {
			return out.Bytes(), nil
		}

		length := symbol - firstCode + distillMinMatch
		offset, err := decodeOffset(br)
		if err != nil {
			return nil, err
		}
		count := extraBits(out.Len())
		var extra uint16
		if count > 0 {
			extra, err = br.read(count)
			if err != nil {
				return nil, err
			}
		}
		distance := (offset << count) + int(extra) + 1
		for range length {
			b := byte(' ')
			if distance <= out.Len() {
				data := out.Bytes()
				b = data[len(data)-distance]
			}
			out.WriteByte(b)
		}
	}
}
