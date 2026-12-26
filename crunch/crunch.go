// Package crunch decompresses Crunch v1 and v2 files.
//
// The Crunch format was created in the mid-1980s by Steven Greenberg.
//
// Crunch only compressed single files and used an unusual naming convention
// by replacing the second character of the file extension with the letter Z.
// For example, READ.TXT compressed becomes READ.TZT.
//
// In 1986, people such as Frank Prindle and Skip Hansen released
// a [C portable] port and an MS-DOS port respectively.
//
// [JSTFFP] has a detailed page and useful linked examples for crunch.
//
// The core of this package was prompted using Gemini 4 Neon in December 2026.
// I have then reviewed, documented, and refactored when needed.
//
// [C portable]: https://ftp.sunet.se/mirror/archive/ftp.sunet.se/pub/pc/mirror/simtelnet/msdos/compress/uncr233.zip
// [JSTFFP]: https://fileformats.archiveteam.org/wiki/Crunch
package crunch

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"

	"github.com/bengarrett/library/internal/cpm"
	"github.com/bengarrett/library/rle90"
)

var (
	ErrChecksum    = errors.New("crunch: checksum mismatch")
	ErrCorrupt     = errors.New("crunch: corrupt compressed data")
	ErrFormat      = errors.New("crunch: invalid header")
	ErrUnsupported = errors.New("crunch: unsupported revision")
)

const (
	// Two-byte file signature at the start of every Crunch file.
	magic0 = 0x76
	magic1 = 0xFE

	// Supported format revision ranges for Crunch v1 and v2.
	v1Min = 0x10 // first v1 revision byte
	v1Max = 0x1F // last v1 revision byte
	v2Min = 0x20 // first v2 revision byte
	v2Max = 0x2F // last v2 revision byte

	// Special codes reserved in the compression dictionary.
	codeEOF   = 0x100 // marks the end of the compressed data
	codeReset = 0x101 // clears the dictionary and starts fresh
	codeSpare = 0x103 // first slot available for learned patterns
	maxCode   = 4096  // maximum number of dictionary entries

	// Bit width range used when reading compressed codes.
	minBits = 9
	maxBits = 12

	// Crunch v1 lookup table and run-length settings.
	v1NoPrefix  = 0xFFFF // entry has no previous pattern linked to it
	v1TableMask = 0x0FFF // keeps table indexes within 0-4095
	v1ProbeStep = 101    // step size when searching for a free table slot

	// Crunch v2 lookup table and entry flags.
	v2HashSize   = 5003   // size of the hash lookup table
	v2Empty      = -1     // marks an unused slot in the lookup table
	v2NoPrefix   = 0x6FFF // entry has no previous pattern linked to it
	v2Pending    = 0x7FFF // temporary marker for an entry being created
	v2Referenced = 0x2000 // flag showing another entry builds on this one
	v2PrefixMask = 0x0FFF // masks out flags to get the previous entry index

	format = "crunch %s: %w"
)

// Header holds metadata from a Crunch file header.
type Header struct {
	Name     string // original file name before it was crunched
	Revision byte   // Crunch format version used to compress the file
	Checksum uint16 // simple number used to check the unpacked file is intact
}

// Reader reads uncompressed data from a Crunch file.
type Reader struct {
	Header

	r *bytes.Reader
}

// NewReader reads a crunch file from r, verifies the checksum when present,
// and returns a Reader for the uncompressed data.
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

	name, err := null(br)
	if err != nil {
		return nil, fmt.Errorf(format, "read filename", err)
	}

	var info [4]byte
	_, err = io.ReadFull(br, info[:])
	if err != nil {
		return nil, fmt.Errorf(format, "read info", err)
	}

	revision := info[0]         // creator revision stored in the header
	compression := info[1]      // compression format revision byte
	hasChecksum := info[2] == 0 // zero means a 16-bit checksum follows the data
	var data []byte
	switch {
	case compression >= v1Min && compression <= v1Max:
		data, err = decruncher(br)
	case compression >= v2Min && compression <= v2Max:
		data, err = decode(br)
	default:
		return nil, fmt.Errorf("crunch revision 0x%02X: %w", compression, ErrUnsupported)
	}
	if err != nil {
		return nil, err
	}

	var checksum uint16
	if hasChecksum {
		err = binary.Read(br, binary.LittleEndian, &checksum)
		if err != nil {
			return nil, fmt.Errorf(format, "read checksum", err)
		}
		if got := Checksum(data); got != checksum {
			return nil, fmt.Errorf("crunch expected 0x%04X, got 0x%04X: %w", checksum, got, ErrChecksum)
		}
	}

	return &Reader{
		Name:     name,
		Revision: revision,
		Checksum: checksum,
		r:        bytes.NewReader(data),
	}, nil
}

// Read reads uncompressed bytes into p from the stream.
func (r *Reader) Read(p []byte) (int, error) {
	return r.r.Read(p) //nolint:wrapcheck // bytes.Reader only returns io.EOF
}

// Close implements [io.Closer].
func (r *Reader) Close() error {
	// this does nothing because all data is buffered in memory
	return nil
}

// Checksum calculates the 16-bit unsigned byte sum used by Crunch files.
func Checksum(data []byte) uint16 {
	return cpm.Checksum(data)
}

// bitReader reads a file a few bits at a time instead of whole bytes.
type bitReader struct {
	r        *bufio.Reader
	buf      uint32
	bitCount uint
}

// read grabs the next n bits from the file.
func (b *bitReader) read(n uint) (uint16, error) {
	const (
		byteBits   = 8
		maxBitRead = 16
	)
	if n > maxBitRead {
		return 0, ErrCorrupt
	}

	for b.bitCount < n {
		by, err := b.r.ReadByte()
		if err != nil {
			return 0, fmt.Errorf(format, "read byte", err)
		}

		b.buf = (b.buf << byteBits) | uint32(by)
		b.bitCount += byteBits
	}

	b.bitCount -= n
	mask := (uint32(1) << n) - 1
	val := (b.buf >> b.bitCount) & mask
	if val > math.MaxUint16 {
		return 0, ErrCorrupt
	}

	return uint16(val), nil
}

// state keeps track of the dictionary and progress while unpacking Crunch v2 data.
type state struct {
	prefix    [maxCode]uint16   // index of the earlier part of each pattern
	suffix    [maxCode]byte     // last byte of each pattern
	lookup    [v2HashSize]int16 // lookup table used when the dictionary is full
	stack     [maxCode]byte     // scratch space for rebuilding a pattern in reverse
	entry     uint16            // next free slot in the dictionary
	codeSize  uint              // current number of bits per code
	threshold uint16            // threshold where codeSize grows by one bit
	full      int               // tracks whether the dictionary has filled up
	duplicate bool              // skips adding a duplicate entry on the next step
	previous  uint16            // previous code read from the stream
	first     byte              // first byte of the pattern just unpacked
}

// hash returns the starting table index and step size for a prefix and suffix pair.
func hash(prefix uint16, suffix byte) (int, int) {
	const (
		nibbleShift = 4
		nibbleMask  = 0xF
		byteShift   = 8
		byteMask    = 0xFF
	)
	mid := ((prefix >> nibbleShift) & byteMask) ^ uint16(suffix)
	high := (prefix & nibbleMask) << byteShift
	h := int((mid | high) + 1)
	return h, h - v2HashSize
}

// figure finds an empty slot in the lookup table and records the current entry there.
func (s *state) figure(prefix uint16, suffix byte) {
	if s.entry > math.MaxInt16 {
		return
	}

	idx, disp := hash(prefix, suffix)
	for s.lookup[idx] != v2Empty {
		idx += disp
		if idx < 0 || idx >= v2HashSize {
			idx += v2HashSize
		}
	}
	s.lookup[idx] = int16(s.entry)
}

// add a new pattern to the dictionary and grows the bit width when needed.
func (s *state) add(prefix uint16, suffix byte) {
	if s.entry >= maxCode {
		return
	}
	s.figure(prefix, suffix)
	s.prefix[s.entry] = prefix
	s.suffix[s.entry] = suffix
	s.entry++

	if s.entry >= s.threshold {
		if s.codeSize < maxBits {
			s.codeSize++
			s.threshold = (s.threshold << 1) | 1
		} else {
			s.full++
		}
	}
}

// replace an unused pattern in the dictionary once it is full.
func (s *state) replace(prefix uint16, suffix byte) {
	idx, disp := hash(prefix, suffix)
	for s.lookup[idx] != v2Empty {
		cand := s.lookup[idx]
		if s.prefix[cand]&v2Referenced == 0 {
			s.prefix[cand] = prefix
			s.suffix[cand] = suffix
			return
		}

		idx += disp
		if idx < 0 || idx >= v2HashSize {
			idx += v2HashSize
		}
	}
}

// reset clears the dictionary back to its starting single-byte entries.
func (s *state) reset() {
	s.entry = 0
	s.full = 0
	s.codeSize = minBits
	s.threshold = (1 << minBits) - 1
	s.duplicate = true
	s.previous = v2NoPrefix
	for i := range s.lookup {
		s.lookup[i] = v2Empty
	}
	for i := range 0x100 {
		s.add(v2NoPrefix, byte(i))
	}
	for range 4 {
		s.add(v2Pending, 0)
	}
}

// decode turns one compressed code back into its original bytes and writes them to buf.
func (s *state) decode(code uint16, buf *bytes.Buffer) error {
	if buf == nil {
		return nil
	}
	if code >= maxCode {
		return ErrCorrupt
	}

	if code >= s.entry {
		if code > s.entry || s.previous == v2NoPrefix {
			return ErrCorrupt
		}

		s.duplicate = true
		s.add(s.previous, s.first)
	}

	s.prefix[code] |= v2Referenced

	var top int
	cur := code
	for cur > 0xFF {
		if top >= maxCode-1 {
			return ErrCorrupt
		}

		s.stack[top] = s.suffix[cur]
		top++
		cur = s.prefix[cur] & v2PrefixMask
	}

	s.first = s.suffix[cur] // keep the first byte for the next dictionary entry
	buf.WriteByte(s.first)
	for top > 0 {
		top--
		buf.WriteByte(s.stack[top])
	}

	return nil
}

// decode unpacks a Crunch v2 stream then expands repeated byte runs.
func decode(br *bufio.Reader) ([]byte, error) {
	bits := &bitReader{r: br, buf: 0, bitCount: 0}
	var state state
	state.reset()

	const (
		full      = 2
		maxOutput = 256 << 20 // cap decompressed output at 256 MiB
	)
	previous := uint16(v2NoPrefix)
	var buf bytes.Buffer
	for {
		code, err := bits.read(state.codeSize)
		if err != nil {
			return nil, err
		}

		switch {
		case code == codeEOF:
			return rle90.Decode(buf.Bytes()), nil
		case code == codeReset:
			state.reset()
			previous = v2NoPrefix
			continue
		case code > codeReset && code <= codeSpare:
			continue
		}

		state.previous = previous
		previous = code
		err = state.decode(code, &buf)
		if err != nil {
			return nil, err
		}
		if buf.Len() > maxOutput {
			return nil, ErrCorrupt
		}

		// Once fullFlag reaches full, after filling the last 12-bit slot and
		// waiting one code, switch from adding entries to reusing unused ones.
		switch {
		case state.full == full:
			state.replace(state.previous, state.first)
		case state.duplicate:
			state.duplicate = false
		default:
			state.add(state.previous, state.first)
		}
	}
}

// null reads a null-terminated filename,
// clearing bit 7 as used for attribute flags on CP/M.
func null(br *bufio.Reader) (string, error) {
	name, err := cpm.NullString(br)
	if errors.Is(err, cpm.ErrFormat) {
		return "", ErrFormat
	}
	if err != nil {
		return "", fmt.Errorf(format, "read filename", err)
	}
	return name, nil
}

// entry holds one slot in the Crunch v1 compression dictionary.
type entry struct {
	used        bool   // whether this slot currently holds an entry
	follower    byte   // last byte of this pattern
	next        uint16 // next slot index when two patterns hash to the same spot
	predecessor uint16 // index of the earlier part of this pattern
}

// lookup stores the Crunch v1 lookup dictionary.
type lookup struct {
	entries [maxCode]entry
}

// start picks a starting slot in the Crunch v1 table for a pattern pair.
func start(previous uint16, follower byte) uint16 {
	const (
		floor  = 0x0800
		rshift = 6
	)
	local := (uint32(previous+uint16(follower)) | floor) & math.MaxUint16
	local *= local
	return uint16((local >> rshift) & v1TableMask)
}

func newTable() *lookup {
	t := &lookup{entries: [maxCode]entry{}}
	// Slot 0 is reserved for the EOF/stop code.
	t.entries[0].used = true
	for i := range 256 {
		t.update(v1NoPrefix, byte(i))
	}
	return t
}

// update adds a new pattern to the Crunch v1 table, probing forward if the slot is taken.
func (t *lookup) update(previous uint16, follower byte) {
	idx := start(previous, follower)
	if !t.entries[idx].used {
		t.entries[idx] = entry{
			used:        true,
			follower:    follower,
			next:        0,
			predecessor: previous,
		}
		return
	}

	for steps := 0; t.entries[idx].next != 0 && steps < maxCode; steps++ {
		idx = t.entries[idx].next
	}

	last := idx
	idx = (idx + v1ProbeStep) & v1TableMask
	for t.entries[idx].used {
		idx = (idx + 1) & v1TableMask
	}

	t.entries[last].next = idx
	t.entries[idx] = entry{
		used:        true,
		follower:    follower,
		next:        0,
		predecessor: previous,
	}
}

// expand walks back through a Crunch v1 code to collect its bytes onto stack in reverse order.
func (t *lookup) expand(code, previous uint16, first byte, stack []byte) (byte, []byte, error) {
	if code >= maxCode {
		return 0, nil, ErrCorrupt
	}

	current := code
	if !t.entries[current].used {
		stack = append(stack, first)
		current = previous
	}
	for t.entries[current].predecessor != v1NoPrefix {
		if len(stack) >= maxCode {
			return 0, nil, ErrCorrupt
		}

		stack = append(stack, t.entries[current].follower)
		current = t.entries[current].predecessor
	}
	first = t.entries[current].follower
	stack = append(stack, first)
	return first, stack, nil
}

// decruncher unpacks a Crunch v1 stream using fixed 12-bit codes with 0 as the end
// marker, then expands repeated byte runs.
func decruncher(br *bufio.Reader) ([]byte, error) {
	const (
		limit    = 256
		dropBits = 4
	)
	bits := &bitReader{r: br, buf: 0, bitCount: 0}
	table := newTable()
	remaining := maxCode - limit - 1

	previous, err := bits.read(maxBits)
	if err != nil {
		return nil, err
	}
	if previous == 0 {
		return nil, nil
	}
	if previous >= maxCode || !table.entries[previous].used {
		return nil, ErrCorrupt
	}

	first := table.entries[previous].follower
	var raw bytes.Buffer
	raw.WriteByte(first)

	const maxOutput = 256 << 20 // cap decompressed output at 256 MiB
	stack := make([]byte, 0, maxCode)
	for {
		code, err := bits.read(maxBits)
		if err != nil {
			return nil, err
		}
		if code == 0 {
			// Discard trailing 4-bit zero padding when EOF falls mid-byte
			// so br is aligned for the 2-byte checksum.
			if bits.bitCount >= dropBits {
				bits.bitCount = 0
				bits.buf = 0
			}
			break
		}

		first, stack, err = table.expand(code, previous, first, stack[:0])
		if err != nil {
			return nil, err
		}
		for _, b := range slices.Backward(stack) {
			raw.WriteByte(b)
		}
		if raw.Len() > maxOutput {
			return nil, ErrCorrupt
		}
		if remaining > 0 {
			table.update(previous, first)
			remaining--
		}
		previous = code
	}

	return rle90.Decode(raw.Bytes()), nil
}
