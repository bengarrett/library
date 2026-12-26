// Package unshrink registers the legacy ZIP Shrink decompression method with [archive/zip].
//
// Unshrink was a decompression method authored in 1989 by Phil Katz
// and used in his MS-DOS compression tool, PKZip v0.80 and v0.90.
//
// It is retroactively referred to as ZIP Shrink/Unshrink method 1
// and is based on the LZW algorithm.
//
// This package was first prompted using Gemini in August 2026 and
// manually cleaned to be idiomatic and readable.
//
// In 2020, Jason Summers authored a collection of public domain
// libraries named [oldunzip].
// In-depth [information] on Shrink was authored by Hans Wennborg in 2021,
// who programmed the public domain [shrink.c].
//
// [oldunzip]: https://github.com/jsummers/oldunzip
// [information]: https://www.hanshq.net/zip2.html#shrink
// [shrink.c]: https://www.hanshq.net/files/hwzip/shrink.c
//
//nolint:gochecknoglobals
package unshrink

import (
	"archive/zip"
	"bufio"
	"errors"
	"io"
	"math"
	"sync"
)

var (
	ErrCorrupt  = errors.New("unshrink: corrupt compressed data")
	ErrOverflow = errors.New("unshrink: integer overflow")
)

const Unshrink uint16 = 1 // Method 1: Shrink/Unshrink

const (
	control = 256  // control code for bit expansion or partial clear
	first   = 257  // first free dictionary code
	maxCode = 8192 // maximum dictionary size
	minBits = 9    // initial code width in bits
	maxBits = 13   // maximum code width in bits
)

var registerOnce sync.Once

// Register registers the [Unshrink] decompressor globally with [archive/zip].
func Register() {
	registerOnce.Do(func() {
		zip.RegisterDecompressor(Unshrink, dcomp)
	})
}

// unshrink holds the decoder state and tables for an unshrink stream.
type unshrink struct {
	r io.ByteReader

	stackTop  int    // index of the next free slot in stack
	bitCount  uint   // number of unread bits in bits
	codeSize  uint   // current code width in bits
	bits      uint32 // bit buffer for reading variable-width codes
	freeCode  uint16 // next available dictionary entry index
	lastCode  uint16 // previous decoded code
	firstChar byte   // first byte of the previous decoded string

	prefix [maxCode]uint16
	suffix [maxCode]byte
	stack  [maxCode]byte
	used   [maxCode]bool
}

// dcomp returns an [io.ReadCloser] that decompresses method 1, unshrink streams.
func dcomp(r io.Reader) io.ReadCloser {
	br, ok := r.(io.ByteReader)
	if !ok {
		br = bufio.NewReader(r)
	}

	u := &unshrink{
		r:         br,
		stackTop:  0,
		bitCount:  0,
		codeSize:  minBits,
		bits:      0,
		freeCode:  first,
		lastCode:  math.MaxUint16,
		firstChar: 0,
		prefix:    [maxCode]uint16{},
		suffix:    [maxCode]byte{},
		stack:     [maxCode]byte{},
		used:      [maxCode]bool{},
	}

	// empty prefix table
	for i := range maxCode {
		u.prefix[i] = math.MaxUint16
	}
	// root table entries
	for i := range control {
		u.suffix[i] = byte(i)
	}

	return u
}

func (u *unshrink) Close() error {
	return nil
}

// Read decompresses data into p.
func (u *unshrink) Read(p []byte) (int, error) {
	var n int
	for n < len(p) {
		if u.stackTop > 0 {
			u.stackTop--
			p[n] = u.stack[u.stackTop]
			n++

			continue
		}

		code, err := u.code()
		if err != nil {
			return n, err
		}

		if code == control {
			err = u.code256()
			if err != nil {
				return n, err
			}

			continue
		}

		currentCode := code
		code, err = u.kwProblem(code)
		if err != nil {
			return n, err
		}
		err = u.traverse(code)
		if err != nil {
			return n, err
		}
		u.update()
		u.lastCode = currentCode
	}

	return n, nil
}

// kwProblem handles an edge case [documented] as the LZW "KwKwK problem".
//
// documented: https://www.hanshq.net/zip2.html#lzwalg
func (u *unshrink) kwProblem(code uint16) (uint16, error) {
	if code >= maxCode {
		return 0, ErrCorrupt
	}
	if code >= first && u.prefix[code] == math.MaxUint16 {
		if u.lastCode == math.MaxUint16 || u.stackTop >= maxCode-1 {
			return 0, ErrCorrupt
		}
		u.stack[u.stackTop] = u.firstChar
		u.stackTop++
		code = u.lastCode
	}

	return code, nil
}

// traverse dictionary tree up to root.
func (u *unshrink) traverse(code uint16) error {
	for code >= control && code != math.MaxUint16 {
		if code >= maxCode || u.stackTop >= maxCode-1 {
			return ErrCorrupt
		}
		u.stack[u.stackTop] = u.suffix[code]
		u.stackTop++
		code = u.prefix[code]
	}
	if code != math.MaxUint16 {
		u.firstChar = u.suffix[code]
		u.stack[u.stackTop] = u.firstChar
		u.stackTop++
	}
	return nil
}

// update LZW dictionary entry.
func (u *unshrink) update() {
	if u.lastCode != math.MaxUint16 && u.freeCode < maxCode {
		u.prefix[u.freeCode] = u.lastCode
		u.suffix[u.freeCode] = u.firstChar

		// scan forward to find the next available free code
		for u.freeCode < maxCode && u.prefix[u.freeCode] != math.MaxUint16 {
			u.freeCode++
		}
	}
}

// code256 is the control code for bit expansion or partial clearing of the dictionary.
func (u *unshrink) code256() error {
	code, err := u.code()
	if err != nil {
		return err
	}

	const (
		bitExpansion = 1
		partialClear = 2
	)
	switch code {
	case bitExpansion:
		if u.codeSize >= maxBits {
			return ErrCorrupt
		}
		u.codeSize++
	case partialClear:
		u.partialClear()
	}

	return nil
}

// partialClear removes all the strings in the dictionary that are not prefixes of other strings.
func (u *unshrink) partialClear() {
	clear(u.used[:])

	// scan for codes that have been used as a prefix
	for i := uint16(first); i < maxCode; i++ {
		p := u.prefix[i]
		if p != math.MaxUint16 {
			u.used[p] = true
		}
	}

	for i := uint16(first); i < maxCode; i++ {
		if !u.used[i] {
			u.prefix[i] = math.MaxUint16
		}
	}

	// reset freeCode to the first available slot
	u.freeCode = first
	for u.freeCode < maxCode && u.prefix[u.freeCode] != math.MaxUint16 {
		u.freeCode++
	}
}

func (u *unshrink) code() (uint16, error) {
	for u.bitCount < u.codeSize {
		b, err := u.r.ReadByte()
		if err != nil {
			return 0, err //nolint:wrapcheck
		}
		u.bits |= uint32(b) << u.bitCount
		u.bitCount += 8
	}

	mask := uint32((1 << u.codeSize) - 1)
	bits := u.bits & mask
	code := uint16(bits & math.MaxUint16)
	u.bits >>= u.codeSize
	u.bitCount -= u.codeSize

	return code, nil
}
