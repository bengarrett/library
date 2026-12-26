//nolint:gochecknoglobals
package td0

import (
	"errors"
	"fmt"
	"io"
)

// Settings for the TeleDisk "td" compressed format, based on Okumura's [lzhuf.c].
//
// [lzhuf.c]: http://cd.textfiles.com/powerprogramming/PROGTOOL/COMPRESS/LZHSRC10.ZIP

const (
	// Sliding window and Huffman tree settings.
	ringSize  = 4096   // size of the history buffer in bytes
	lookahead = 60     // max match length to look ahead
	threshold = 2      // min match length worth encoding
	litCount  = 256    // single-byte values between 0 and 255
	maxFreq   = 0x8000 // rebuild tree once root count hits this limit

	charCount = litCount - threshold + lookahead
	treeSize  = charCount*2 - 1
	treeRoot  = treeSize - 1

	byteBits        = 8        // bits in one byte
	topBit          = 15       // shift to read the highest bit of uint16
	posShift        = 6        // low bits of a distance index
	posMask         = 0x3f     // mask for the low 6 bits
	lenBias         = 2        // extra bits already present in dLen
	halfDiv         = 2        // divisor when halving tree frequencies
	maxDecompressed = 16 << 20 // cap decompressed output at 16 MiB
)

var (
	// distHigh maps an input byte to the upper 6 bits of a match distance.
	//nolint:dupl // static spec lookup table
	distHigh = [256]byte{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
		0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
		0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
		0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05,
		0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
		0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B,
		0x0C, 0x0C, 0x0C, 0x0C, 0x0D, 0x0D, 0x0D, 0x0D, 0x0E, 0x0E, 0x0E, 0x0E, 0x0F, 0x0F, 0x0F, 0x0F,
		0x10, 0x10, 0x10, 0x10, 0x11, 0x11, 0x11, 0x11, 0x12, 0x12, 0x12, 0x12, 0x13, 0x13, 0x13, 0x13,
		0x14, 0x14, 0x14, 0x14, 0x15, 0x15, 0x15, 0x15, 0x16, 0x16, 0x16, 0x16, 0x17, 0x17, 0x17, 0x17,
		0x18, 0x18, 0x19, 0x19, 0x1A, 0x1A, 0x1B, 0x1B, 0x1C, 0x1C, 0x1D, 0x1D, 0x1E, 0x1E, 0x1F, 0x1F,
		0x20, 0x20, 0x21, 0x21, 0x22, 0x22, 0x23, 0x23, 0x24, 0x24, 0x25, 0x25, 0x26, 0x26, 0x27, 0x27,
		0x28, 0x28, 0x29, 0x29, 0x2A, 0x2A, 0x2B, 0x2B, 0x2C, 0x2C, 0x2D, 0x2D, 0x2E, 0x2E, 0x2F, 0x2F,
		0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
	}

	// distBits gives how many bits to read for each match distance entry.
	//nolint:dupl // static spec lookup table
	distBits = [256]byte{
		0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
		0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
		0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
		0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
		0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
		0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05,
		0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05,
		0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05,
		0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05,
		0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06,
		0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06,
		0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06,
		0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
		0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
		0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
	}
)

// decoder holds the bit reader, Huffman tree, and history buffer for one compressed stream.
type decoder struct {
	src     []byte                    // compressed input bytes
	pos     int                       // current read position in src
	bitBuf  uint16                    // pending bits waiting to be read
	bitLen  int                       // number of valid bits in bitBuf
	freq    [treeSize + 1]uint16      // count for each tree node
	parent  [treeSize + charCount]int // parent index for each node
	child   [treeSize]int             // child index for each node
	ring    [ringSize]byte            // recent output history buffer
	ringPos int                       // next write position in ring
}

// decompress unpacks a TeleDisk "td" compressed byte stream.
func decompress(src []byte) ([]byte, error) {
	d := &decoder{
		src:     src,
		pos:     0,
		bitBuf:  0,
		bitLen:  0,
		freq:    [treeSize + 1]uint16{},
		parent:  [treeSize + charCount]int{},
		child:   [treeSize]int{},
		ring:    [ringSize]byte{},
		ringPos: 0,
	}

	d.huffman()
	for i := range ringSize - lookahead {
		d.ring[i] = ' '
	}
	d.ringPos = ringSize - lookahead

	var out []byte
	for {
		c, err := d.character()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}

		// literal byte writes it straight out
		if c >= 0 && c < litCount {
			out, err = d.emit(out, byte(c))
			if err != nil {
				return nil, err
			}
			continue
		}

		// back reference copies length bytes from earlier in the ring
		dist, err := d.position()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		start := (d.ringPos - dist - 1) & (ringSize - 1)
		length := c - (litCount - 1) + threshold
		for k := range length {
			out, err = d.emit(out, d.ring[(start+k)&(ringSize-1)])
			if err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// emit appends b to out and the sliding window, enforcing maxDecompressed.
func (d *decoder) emit(out []byte, b byte) ([]byte, error) {
	if len(out) >= maxDecompressed {
		return nil, fmt.Errorf("%w: decompressed data exceeds %d bytes", ErrEncoding, maxDecompressed)
	}
	out = append(out, b)
	d.ring[d.ringPos] = b
	d.ringPos = (d.ringPos + 1) & (ringSize - 1)
	return out, nil
}

// getBit reads and returns the next single bit from the input stream.
func (d *decoder) getBit() (int, error) {
	for d.bitLen <= byteBits && d.pos < len(d.src) {
		b := uint16(d.src[d.pos])
		d.pos++
		d.bitBuf |= b << (byteBits - d.bitLen)
		d.bitLen += byteBits
	}
	if d.bitLen == 0 {
		return 0, io.EOF
	}

	bit := int(d.bitBuf >> topBit)
	d.bitBuf <<= 1
	d.bitLen--
	return bit, nil
}

// getByte reads and returns the next 8 bits from the input stream as a byte value.
func (d *decoder) getByte() (int, error) {
	for d.bitLen <= byteBits && d.pos < len(d.src) {
		b := uint16(d.src[d.pos])
		d.pos++
		d.bitBuf |= b << (byteBits - d.bitLen)
		d.bitLen += byteBits
	}
	if d.bitLen < byteBits {
		return 0, io.EOF
	}
	val := int(d.bitBuf >> byteBits)
	d.bitBuf <<= byteBits
	d.bitLen -= byteBits
	return val, nil
}

// huffman initializes the Huffman tree with equal weights for every symbol.
func (d *decoder) huffman() {
	for i := range charCount {
		d.freq[i] = 1
		d.child[i] = i + treeSize
		d.parent[i+treeSize] = i
	}
	i, j := 0, charCount
	for j <= treeRoot {
		d.freq[j] = d.freq[i] + d.freq[i+1]
		d.child[j] = i
		d.parent[i] = j
		d.parent[i+1] = j
		i += 2
		j++
	}
	d.freq[treeSize] = 0xffff
	d.parent[treeRoot] = 0
}

// rebuild halves all symbol weights and reconstructs the Huffman tree so counts do not overflow.
func (d *decoder) rebuild() {
	// collect leaf nodes at the front and halve their weights
	n := 0
	for i := range treeSize {
		if d.child[i] >= treeSize {
			d.freq[n] = (d.freq[i] + 1) / halfDiv
			d.child[n] = d.child[i]
			n++
		}
	}

	// rebuild internal nodes in sorted weight order
	i := 0
	for j := charCount; j < treeSize; j++ {
		sum := d.freq[i] + d.freq[i+1]
		d.freq[j] = sum
		k := j - 1
		for sum < d.freq[k] {
			k--
		}
		k++
		copy(d.freq[k+1:j+1], d.freq[k:j])
		d.freq[k] = sum
		copy(d.child[k+1:j+1], d.child[k:j])
		d.child[k] = i
		i += 2
	}

	// restore parent links for every node
	for i := range treeSize {
		k := d.child[i]
		d.parent[k] = i
		if k < treeSize {
			d.parent[k+1] = i
		}
	}
}

// update increments the weight for symbol and reorders parent nodes up to the root.
func (d *decoder) update(symbol int) {
	if d.freq[treeRoot] == maxFreq {
		d.rebuild()
	}
	symbol = d.parent[symbol+treeSize]
	for {
		d.freq[symbol]++
		freq := d.freq[symbol]
		next := symbol + 1
		if freq > d.freq[next] {
			for freq > d.freq[next+1] {
				next++
			}
			d.swapNodes(symbol, next)
			symbol = next
		}
		symbol = d.parent[symbol]
		if symbol == 0 {
			break
		}
	}
}

// swapNodes swaps the weights, children, and parent links of tree nodes a and b.
func (d *decoder) swapNodes(a, b int) {
	d.freq[a], d.freq[b] = d.freq[b], d.freq[a]

	ca := d.child[a]
	cb := d.child[b]
	d.child[a], d.child[b] = cb, ca

	d.parent[ca] = b
	if ca < treeSize {
		d.parent[ca+1] = b
	}
	d.parent[cb] = a
	if cb < treeSize {
		d.parent[cb+1] = a
	}
}

// character walks the Huffman tree to decode the next symbol and updates its weight.
func (d *decoder) character() (int, error) {
	c := d.child[treeRoot]
	for c < treeSize {
		bit, err := d.getBit()
		if err != nil {
			return 0, err
		}
		c += bit
		c = d.child[c]
	}
	c -= treeSize
	d.update(c)
	return c, nil
}

// position reads and returns the back-reference distance from the input stream.
func (d *decoder) position() (int, error) {
	i, err := d.getByte()
	if err != nil {
		return 0, err
	}
	high := int(distHigh[i]) << posShift
	extra := int(distBits[i]) - lenBias
	for extra > 0 {
		bit, err := d.getBit()
		if err != nil {
			return 0, err
		}
		i = (i << 1) + bit
		extra--
	}
	return high | (i & posMask), nil
}
