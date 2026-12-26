package dms

import "fmt"

const (
	deepWindowSize = 16384
	deepWindowMask = deepWindowSize - 1
	deepMaxMatch   = 60
	deepMinMatch   = 3
	deepStartPos   = deepWindowSize - deepMaxMatch

	deepByteCount = 256
	deepPairStep  = 2
	deepSymbols   = deepByteCount - deepMinMatch + deepMaxMatch + 1
	deepTreeSize  = deepSymbols*2 - 1
	deepRoot      = deepTreeSize - 1
	deepMaxWeight = 0x8000
	deepSentinel  = 0xFFFF
)

// deep unpacks DMS mode 4 tracks using a self-updating lookup tree and recent-byte buffer.
type deep struct {
	bits     bitReader
	weight   [deepTreeSize + 1]int
	parent   [deepTreeSize + deepSymbols]int
	child    [deepTreeSize]int
	history  [deepWindowSize]byte
	writePos int
	distCode [tableSize]byte
	distLen  [tableSize]byte
}

func newDeep() *deep {
	distCode, distLen := distanceTables()
	d := &deep{
		bits:     bitReader{data: nil, index: 0, buffer: 0, count: 0},
		weight:   [deepTreeSize + 1]int{},
		parent:   [deepTreeSize + deepSymbols]int{},
		child:    [deepTreeSize]int{},
		history:  [deepWindowSize]byte{},
		writePos: deepStartPos,
		distCode: distCode,
		distLen:  distLen,
	}
	d.init()
	return d
}

// init sets up the starting lookup tree with equal weights.
func (d *deep) init() {
	for i := range deepSymbols {
		d.weight[i] = 1
		d.child[i] = i + deepTreeSize
		d.parent[i+deepTreeSize] = i
	}
	i, j := 0, deepSymbols
	for j <= deepRoot {
		d.weight[j] = d.weight[i] + d.weight[i+1]
		d.child[j] = i
		d.parent[i] = j
		d.parent[i+1] = j
		i += deepPairStep
		j++
	}
	d.weight[deepTreeSize] = deepSentinel
	d.parent[deepRoot] = 0
}

// rebuild halves symbol weights and rebuilds the tree when weights grow too large.
func (d *deep) rebuild() {
	j := 0
	for i := range deepTreeSize {
		if d.child[i] >= deepTreeSize {
			d.weight[j] = (d.weight[i] + 1) / deepPairStep
			d.child[j] = d.child[i]
			j++
		}
	}
	for i, j := 0, deepSymbols; j < deepTreeSize; i, j = i+deepPairStep, j+1 {
		k := i + 1
		sum := d.weight[i] + d.weight[k]
		d.weight[j] = sum
		k = j - 1
		for sum < d.weight[k] {
			k--
		}
		k++
		length := j - k
		copy(d.weight[k+1:k+1+length], d.weight[k:k+length])
		d.weight[k] = sum
		copy(d.child[k+1:k+1+length], d.child[k:k+length])
		d.child[k] = i
	}
	for i := range deepTreeSize {
		d.link(d.child[i], i)
	}
}

// link updates the parent entry for a node and, for branches, its paired sibling.
func (d *deep) link(child, parent int) {
	d.parent[child] = parent
	if child < deepTreeSize {
		d.parent[child+1] = parent
	}
}

// swap exchanges two nodes' weights, children, and parent links.
func (d *deep) swap(a, b int) {
	d.weight[a], d.weight[b] = d.weight[b], d.weight[a]
	childA, childB := d.child[a], d.child[b]
	d.child[a], d.child[b] = childB, childA
	d.link(childA, b)
	d.link(childB, a)
}

// update adds one to a symbol's weight and keeps the tree ordered.
func (d *deep) update(symbol int) {
	if d.weight[deepRoot] == deepMaxWeight {
		d.rebuild()
	}
	node := d.parent[symbol+deepTreeSize]
	for {
		d.weight[node]++
		w := d.weight[node]
		next := node + 1
		if w > d.weight[next] {
			for w > d.weight[next+1] {
				next++
			}
			d.swap(node, next)
			node = next
		}
		node = d.parent[node]
		if node == 0 {
			break
		}
	}
}

// symbol reads the next byte or copy length from the stream.
func (d *deep) symbol() (int, error) {
	node := d.child[deepRoot]
	for node < deepTreeSize {
		bit, err := d.bits.get(1)
		if err != nil {
			return 0, fmt.Errorf("%w: deep symbol truncated", ErrInvalid)
		}
		node += int(bit)
		node = d.child[node]
	}
	symbol := node - deepTreeSize
	d.update(symbol)
	return symbol, nil
}

// distance reads how far back to copy bytes from.
func (d *deep) distance() (int, error) {
	const byteMask = 0xFF
	code, err := d.bits.get(bitsPerByte)
	if err != nil {
		return 0, fmt.Errorf("%w: deep distance high truncated", ErrInvalid)
	}
	extraBits := uint(d.distLen[code])
	extra, err := d.bits.get(extraBits)
	if err != nil {
		return 0, fmt.Errorf("%w: deep distance low truncated", ErrInvalid)
	}
	return (int(d.distCode[code]) << bitsPerByte) | (((int(code) << extraBits) | int(extra)) & byteMask), nil
}

// unpack reads size bytes of mode 4 data from src.
func (d *deep) unpack(src []byte, size int) ([]byte, error) {
	if size <= 0 || size > maxTrackBytes {
		return nil, fmt.Errorf("%w: invalid deep output size %d", ErrInvalid, size)
	}
	d.bits = bitReader{data: src, index: 0, buffer: 0, count: 0}
	out := make([]byte, 0, size)

	for len(out) < size {
		sym, err := d.symbol()
		if err != nil {
			return nil, err
		}
		if sym >= 0 && sym < deepByteCount {
			b := byte(sym)
			out = append(out, b)
			d.history[d.writePos&deepWindowMask] = b
			d.writePos++
			continue
		}
		length := sym - deepByteCount + deepMinMatch
		dist, err := d.distance()
		if err != nil {
			return nil, err
		}
		readPos := d.writePos - dist - 1
		for range length {
			if len(out) >= size {
				break
			}
			ch := d.history[readPos&deepWindowMask]
			readPos++
			out = append(out, ch)
			d.history[d.writePos&deepWindowMask] = ch
			d.writePos++
		}
	}

	d.writePos = (d.writePos + deepMaxMatch) & deepWindowMask
	return out, nil
}
