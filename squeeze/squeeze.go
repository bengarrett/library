// Package squeeze decompresses CP/M Squeeze files.
//
// Squeeze was first conceptualized by Richard Greenlaw for the CP/M operating
// system, likely in 1981. It was ported to the Computer Innovations C86
// compiler by Robert J. Beilstein, likely in the early 1980s,
// and that port was adopted by Thom Henderson for his ARC compression tool.
//
// Squeeze only compressed single files and used an unusual naming convention
// by replacing the second character of the file extension with the letter Q.
// For example, READ.TXT compressed becomes READ.TQT.
//
// The package also supports [Huffman] squeezed streams that are known
// as Method 4 used in ARC by Thom Henderson of
// System Enhancement Associates (SEA), and the optional 8-byte
// timestamp extension documented in SQDATE.DOC (Paul J. Homchick, 1985)
// and on the [Squeeze] wiki page.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [Huffman]: https://stuff.mit.edu/afs/sipb/user/mkgray/ath/afs/oldfiles/ath/oldfiles/jik/sipbsrc/sun4m_51/arc/arcusq.c
// [Squeeze]: https://fileformats.archiveteam.org/wiki/Squeeze
package squeeze

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/bengarrett/library/dostime"
	"github.com/bengarrett/library/internal/cpm"
	"github.com/bengarrett/library/rle90"
)

var (
	ErrFormat   = errors.New("squeeze: invalid header")
	ErrChecksum = errors.New("squeeze: checksum mismatch")
	ErrTree     = errors.New("squeeze: invalid huffman tree")
)

const (
	magic0 = 0x76
	magic1 = 0xFF

	dateSig = 0xFF77 // optional timestamp extension signature (SQDATE.DOC)
	dateLen = 8      // length of the optional timestamp extension block

	special  = 256 // Special end-of-file token for Huffman squeeze
	maxNodes = 257 // Maximum number of Huffman tree nodes

	format = "squeeze %s: %w"
)

// Header holds metadata from a standalone Squeeze (.?Q?) file header.
type Header struct {
	Name     string    // original uncompressed filename
	Checksum uint16    // 16-bit additive checksum of the uncompressed data
	Modified time.Time // optional timestamp extension, zero if absent
}

// Reader reads uncompressed data from a standalone Squeeze (.?Q?) file.
type Reader struct {
	Header

	r *bytes.Reader
}

// NewReader reads a standalone Squeeze file from r, verifies its
// 16-bit additive checksum, and returns a Reader for the uncompressed data.
func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReader(r)

	var magic [2]byte
	_, err := io.ReadFull(br, magic[:])
	if err != nil {
		return nil, fmt.Errorf(format, "read magic", err)
	}
	if magic[0] != magic0 || magic[1] != magic1 {
		return nil, ErrFormat
	}

	var checksum uint16
	err = binary.Read(br, binary.LittleEndian, &checksum)
	if err != nil {
		return nil, fmt.Errorf(format, "read checksum", err)
	}

	name, err := nullString(br)
	if err != nil {
		return nil, fmt.Errorf(format, "read filename", err)
	}

	data, err := Read(br)
	if err != nil {
		return nil, err
	}

	if got := Checksum(data); got != checksum {
		return nil, fmt.Errorf("squeeze expected 0x%04X, got 0x%04X: %w", checksum, got, ErrChecksum)
	}

	return &Reader{
		Name:     name,
		Checksum: checksum,
		Modified: readTimestamp(br),
		r:        bytes.NewReader(data),
	}, nil
}

// readTimestamp parses the optional 8-byte SQDATE.DOC timestamp trailer
// immediately following the Huffman stop code.
func readTimestamp(r io.Reader) time.Time {
	var ext [dateLen]byte
	_, err := io.ReadFull(r, ext[:])
	if err != nil {
		return time.Time{}
	}
	sig := binary.LittleEndian.Uint16(ext[0:2])
	date := binary.LittleEndian.Uint16(ext[2:4])
	clock := binary.LittleEndian.Uint16(ext[4:6])
	sum := binary.LittleEndian.Uint16(ext[6:8])
	if sig != dateSig || sig+date+clock != sum {
		return time.Time{}
	}
	return dostime.Local(date, clock)
}

// Read reads uncompressed bytes into p from the stream.
func (r *Reader) Read(p []byte) (int, error) {
	return r.r.Read(p) //nolint:wrapcheck // bytes.Reader only returns io.EOF
}

// Close implements [io.Closer].
func (r *Reader) Close() error {
	return nil
}

// Checksum calculates the 16-bit unsigned byte sum used by Squeeze files.
func Checksum(data []byte) uint16 {
	return cpm.Checksum(data)
}

// Read decompresses a raw Huffman plus RLE90 squeezed stream,
// in use with both standalone Squeeze files and SEA ARC method 4.
func Read(r io.Reader) ([]byte, error) {
	nodes, err := readTree(r)
	if err != nil {
		return nil, err
	}

	raw, err := decodeHuffman(r, nodes)
	if err != nil {
		return nil, err
	}

	return rle90.Decode(raw), nil
}

// huffNode holds the left and right child indices for one Huffman tree node.
type huffNode struct {
	child [2]int16
}

// readTree reads the Huffman tree node table from r.
func readTree(r io.Reader) ([]huffNode, error) {
	var count int16
	err := binary.Read(r, binary.LittleEndian, &count)
	if err != nil {
		return nil, fmt.Errorf(format, "read count", err)
	}
	if count < 0 || count > maxNodes {
		return nil, fmt.Errorf("squeeze node count %d: %w", count, ErrTree)
	}

	nodes := make([]huffNode, count)
	for i := range nodes {
		err = binary.Read(r, binary.LittleEndian, &nodes[i].child[0])
		if err != nil {
			return nil, fmt.Errorf(format, "read left child", err)
		}
		err = binary.Read(r, binary.LittleEndian, &nodes[i].child[1])
		if err != nil {
			return nil, fmt.Errorf(format, "read right child", err)
		}
	}

	return nodes, nil
}

// decodeHuffman decodes the bit stream using nodes until the special EOF token.
func decodeHuffman(r io.Reader, nodes []huffNode) ([]byte, error) {
	const (
		maxBits   = 7
		maxOutput = 256 << 20 // cap decompressed output at 256 MiB
	)
	br, ok := r.(io.ByteReader)
	if !ok {
		br = bufio.NewReader(r)
	}
	var buf bytes.Buffer
	var chr byte
	pos := maxBits + 1

	for {
		val, err := decodeSymbol(br, nodes, &chr, &pos)
		if err != nil {
			return nil, err
		}
		if val == special {
			return buf.Bytes(), nil
		}
		if val < 0 || val > special {
			return nil, fmt.Errorf(format, fmt.Sprintf("invalid symbol %d", val), ErrTree)
		}
		if buf.Len() >= maxOutput {
			return nil, fmt.Errorf(format, "output exceeds limit", ErrTree)
		}
		buf.WriteByte(byte(val)) //nolint:gosec // val is in range 0 to 255
	}
}

// decodeSymbol walks nodes using bits from br until it reaches a leaf symbol.
func decodeSymbol(br io.ByteReader, nodes []huffNode, chr *byte, pos *int) (int16, error) {
	const maxBits = 7
	node := int16(0)
	for node >= 0 {
		*pos++
		if *pos > maxBits {
			b, err := br.ReadByte()
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, fmt.Errorf(format, "unexpected eof before special token", ErrTree)
			}
			if err != nil {
				return 0, fmt.Errorf(format, "read", err)
			}
			*chr = b
			*pos = 0
		}
		bit := (*chr >> *pos) & 1
		if int(node) >= len(nodes) {
			return 0, fmt.Errorf(format, fmt.Sprintf("node index %d out of bounds", node), ErrTree)
		}
		node = nodes[node].child[bit]
	}

	return -(node + 1), nil
}

// nullString reads a null terminated 7-bit ASCII filename from br.
func nullString(br *bufio.Reader) (string, error) {
	name, err := cpm.NullString(br)
	if errors.Is(err, cpm.ErrFormat) {
		return "", ErrFormat
	}
	if err != nil {
		return "", fmt.Errorf(format, "read filename", err)
	}
	return name, nil
}
