// This package is derived from the PKLITE module of Deark,
// https://github.com/jsummers/deark/blob/master/modules/pklite.c
//
// Copyright (C) 2021 Jason Summers
//
// Deark is distributed under the MIT license, whose terms follow.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.

// Package pklite decompresses MS-DOS executables that were packed with PKWARE's PKLITE.
//
// PKLITE was released in 1990 by PKWARE as an executable packer. Unlike the
// legacy ZIP methods in the zip subpackages (zip/unshrink, zip/explode, zip/expand), PKLITE
// is not a ZIP compression method and has no method ID, so it cannot be
// registered with [archive/zip]. Instead it is a stand-alone decompressor
// that takes a packed file and returns the original executable.
//
// PKLITE compressed .COM files (v1.00 to v2.01) and .EXE files of v1.05 to v1.12
// are supported. The EXE support is limited to the large and small compression,
// scrambled decompressors and v1.20 files are not yet supported.
//
// The compression is an LZ77 variant, with 16-bit little-endian bit words that
// are consumed from the least significant bit, and static Huffman codes for the
// match lengths and offsets. The format was documented by Jason Summers
// in the MIT licensed [Deark] project, which this package is based on.
//
// [Deark]: https://github.com/jsummers/deark
//
//nolint:gochecknoglobals,nonamedreturns
package pklite

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
)

var (
	ErrCorrupt     = errors.New("pklite: corrupt compressed data")
	ErrTruncated   = errors.New("pklite: unexpected end of compressed data")
	ErrVariant     = errors.New("pklite: unsupported variant")
	ErrUnsupported = errors.New("pklite: not a supported compressed file")
)

const (
	// MaxSize is the maximum number of bytes that Decompress will return.
	MaxSize = 1 << 20
)

const (
	comBase  = 0x100 // MS-DOS loads a COM file at offset 0x100 of its segment.
	minCOM   = 128   // minimum valid size for a PKLITE compressed COM file.
	stubScan = 64    // the copier stub is found within the first bytes.
	sigScan  = 0x80  // search range for "PKLITE" in COM header
	betaScan = 0x50  // search range for "PK Copyr" in beta COM header

	// Beta COM stub layout.
	betaJump   = 18 // offset of the short jump displacement in beta intro
	betaCopier = 24 // size of beta copier stub before decompressor
	betaDecomp = 10 // length of beta decompressor signature

	// Decompressor opcodes.
	opNOP   = 0x90 // x86 NOP
	opMovSI = 0xbe // x86 MOV SI, imm16

	// Huffman tree limits.
	maxBits  = 12   // maximum Huffman code bit length
	wordBits = 16   // 16-bit word size for bitReader
	wordSize = 2    // 16-bit word size in bytes
	keyBias  = 2    // offset from dec di; dec di before compressed data
	outCap   = 4096 // initial output buffer capacity

	// Match length symbols and biases.
	smallSym   = 7  // long match symbol for small (COM) compression
	smallBias  = 10 // length bias for small compression
	largeSym   = 22 // long match symbol for large (EXE) compression
	largeBias  = 25 // length bias for large compression
	minMatch   = 3  // normal match length bias (sym + 3)
	shortMatch = 2  // 2-byte short match length

	// Special stream byte codes.
	codeSpecial = 0xfd // uncompressed block marker or unsupported special code
	codeSegSep  = 0xfe // segment separator in large compression
	codeStop    = 0xff // stream termination marker

	format = "pklite %s: %w"
)

// Huffman code tables. Each entry packs the bit length in the high 4 bits
// and the code value in the low 12 bits.

// larges holds match length codes for large EXE compression.
var larges = [...]uint16{
	0x2003, 0x3000, 0x4002, 0x4003, 0x4004, 0x500a, 0x500b, 0x500c,
	0x601a, 0x601b, 0x703a, 0x703b, 0x703c, 0x807a, 0x807b, 0x807c,
	0x90fa, 0x90fb, 0x90fc, 0x90fd, 0x90fe, 0x90ff, 0x601c, 0x2002,
}

// smalls holds match length codes for small COM compression.
var smalls = [...]uint16{
	0x2000, 0x3004, 0x3005, 0x400c, 0x400d, 0x400e, 0x400f, 0x3003,
	0x3002,
}

// offsets holds match offset high-bit codes.
var offsets = [...]uint16{
	0x1001, 0x4000, 0x4001, 0x5004, 0x5005, 0x5006, 0x5007, 0x6010,
	0x6011, 0x6012, 0x6013, 0x6014, 0x6015, 0x6016, 0x702e, 0x702f,
	0x7030, 0x7031, 0x7032, 0x7033, 0x7034, 0x7035, 0x7036, 0x7037,
	0x7038, 0x7039, 0x703a, 0x703b, 0x703c, 0x703d, 0x703e, 0x703f,
}

// IsCOM reports whether data looks like a PKLITE compressed COM file.
func IsCOM(data []byte) bool {
	_, _, err := findPos(data)
	return err == nil
}

// Decompress returns the original executable from a PKLITE compressed COM or EXE file.
func Decompress(data []byte) ([]byte, error) {
	if IsEXE(data) {
		return original(data)
	}
	pos, opt, err := findPos(data)
	if err != nil {
		return nil, err
	}
	out, _, err := decode(data, pos, opt)
	return out, err
}

// Read reads all of r and returns the decompressed COM or EXE file.
func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf(format, "read", err)
	}
	return Decompress(data)
}

// options are the decompression variants.
type options struct {
	large      bool // use large exe match length codes
	extra      bool // xor literal bytes with the remaining bit count
	prehistory bool // allow v1.00 beta implied zero byte before output
}

// findPos returns the file offset of the compressed data in a COM file.
func findPos(data []byte) (int, options, error) {
	// PKLITE COM files begin with a small intro.
	// Then a copier that moves the decompressor to the top of memory.
	// Then the decompressor that holds the address of the compressed data.
	// Some tools overwrite the intro,
	// so the copier is searched for rather than expected at a fixed offset.
	var o options
	if len(data) < minCOM {
		return 0, o, ErrUnsupported
	}

	if betaCOM(data) {
		return findBeta(data)
	}
	if !liteCOM(data) {
		return 0, o, ErrUnsupported
	}

	decompressor, ok := findLite(data)
	if !ok {
		return 0, o, ErrUnsupported
	}

	// decompressor: std; mov di,ax; dec di; dec di; mov si,KEY
	sig := [...]byte{0xfd, 0x8b, 0xf8, 0x4f, 0x4f, 0xbe}
	if decompressor < 0 || decompressor+len(sig)+wordSize > len(data) ||
		!bytes.Equal(data[decompressor:decompressor+len(sig)], sig[:]) {
		return 0, o, ErrUnsupported
	}

	pos := int(le16(data, decompressor+len(sig))) + keyBias - comBase
	if pos < 1 || pos >= len(data) {
		return 0, o, ErrUnsupported
	}
	return pos, o, nil
}

// betaCOM reports whether data starts with the PKLITE v1.00 beta COM intro.
func betaCOM(data []byte) bool {
	return data[0] == 0xba && data[3] == 0xa1 && data[6] == 0x2d && data[7] == 0x20
}

// liteCOM reports whether the COM header contains the PKLITE signature.
func liteCOM(data []byte) bool {
	hdr := data[:min(len(data), sigScan)]
	return bytes.Contains(hdr, []byte(signature)) ||
		bytes.Contains(hdr, []byte("PKlite"))
}

// findLite locates the decompressor offset from the standard COM copier stub.
func findLite(data []byte) (int, bool) {
	head := data[:min(len(data), stubScan)]

	// copier: and ax,0xfff0; mov di,ax; mov cx,N; [nop]; mov si,decompressor
	pre := [...]byte{0x25, 0xf0, 0xff, 0x8b, 0xf8, 0xb9}
	i := bytes.Index(head, pre[:])
	if i < 0 {
		return 0, false
	}

	p := i + len(pre) + wordSize // after the cx count
	if p < len(head) && head[p] == opNOP {
		p++
	}
	if p+wordSize >= len(data) || data[p] != opMovSI {
		return 0, false
	}

	return int(le16(data, p+1)) - comBase, true
}

// findBeta locates the compressed data offset in a PKLITE v1.00 beta COM file.
// It returns the file offset, the beta decoding options, or ErrUnsupported.
func findBeta(data []byte) (int, options, error) {
	o := options{
		large:      false,
		extra:      false,
		prehistory: true,
	}

	// the intro: mov dx,N; mov ax,[2]; sub ax,N; mov bx,cs; add bx,N; cmp ax,bx; ja
	if find(data, 0,
		betaJump,
		"\xba??\xa1\x02\x00\x2d??\x8c\xcb??????\x77") != 0 ||
		!bytes.Contains(data[:betaScan], []byte("PK Copyr")) {
		return 0, o, ErrUnsupported
	}

	pos := betaJump + 1 + int(data[betaJump]) // follow the one byte jump
	// copier: cli; mov sp,0x200; mov ss,ax; sti
	const copierSig = "\xfa\xbc\x00\x02\x8e\xd0\xfb"
	if pos+betaCopier+betaDecomp > len(data) ||
		find(data, pos, pos+len(copierSig), copierSig) != pos {
		return 0, o, ErrUnsupported
	}

	decompressor := pos + betaCopier
	// decompressor: std; mov si,KEY; add si,dx; mov di,dx; dec di; dec di
	if find(data, decompressor,
		decompressor+betaDecomp,
		"\xfd\xbe??\x03\xf2\x8b\xfa\x4f\x4f") != decompressor {
		return 0, o, ErrUnsupported
	}

	start := int(le16(data, decompressor+wordSize)) + keyBias - comBase
	if start < 1 || start >= len(data) {
		return 0, o, ErrUnsupported
	}
	return start, o, nil
}

// huffman maps a packed bit length and code value to its decoded symbol.
type huffman map[uint16]uint16

// newTable builds a lookup table from packed length and code entries to symbols.
func newTable(codes []uint16) huffman {
	h := make(huffman, len(codes))
	for sym, lc := range codes {
		h[lc] = uint16(sym)
	}
	return h
}

var (
	smallTable = sync.OnceValue(func() huffman {
		return newTable(smalls[:])
	})
	largeTable = sync.OnceValue(func() huffman {
		return newTable(larges[:])
	})
	offsetTable = sync.OnceValue(func() huffman {
		return newTable(offsets[:])
	})
)

// bitReader reads 16-bit little-endian words and consumes bits from the lowest bit first.
type bitReader struct {
	data []byte // compressed input bytes
	pos  int    // next byte offset in data
	bits uint16 // unread bits in the current word
	n    byte   // number of valid bits remaining in bits
	eof  bool   // true after a bit read runs out of input
}

// fill loads the next 16-bit word into bits.
func (b *bitReader) fill() bool {
	if b.pos+wordSize > len(b.data) {
		return false
	}

	b.bits = le16(b.data, b.pos)
	b.pos += wordSize
	b.n = wordBits
	return true
}

// bit consumes the next bit, refilling eagerly like the original decompressor.
// Running out of data is only an error when a bit is actually needed.
func (b *bitReader) bit() uint16 {
	if b.n == 0 && !b.fill() {
		b.eof = true
		return 0
	}
	v := b.bits & 1
	b.bits >>= 1
	b.n--
	if b.n == 0 {
		b.fill()
	}
	return v
}

// byte returns the next raw byte from data.
func (b *bitReader) byte() (byte, bool) {
	if b.pos >= len(b.data) {
		return 0, false
	}
	v := b.data[b.pos]
	b.pos++
	return v, true
}

// symbol decodes the next Huffman symbol using h.
func (b *bitReader) symbol(h huffman) (int, error) {
	var code, length uint16
	for length < maxBits {
		code = code<<1 | b.bit()
		length++
		if b.eof {
			return 0, ErrTruncated
		}
		if sym, ok := h[length<<maxBits|code]; ok {
			return int(sym), nil
		}
	}
	return 0, ErrCorrupt
}

// decoder holds state while decompressing a single PKLITE stream.
type decoder struct {
	br      *bitReader // input bit stream
	opt     options    // active compression variant options
	lengths huffman    // Huffman table for match lengths
	offsets huffman    // Huffman table for match offset high bits
	longSym int        // symbol introducing a long match or special code
	bias    int        // length bias added to long match extra bytes
	ml2Sym  int        // symbol for a 2-byte match with zero high offset bits
	out     []byte     // decompressed output buffer
}

// newDecoder initializes a decoder starting at start in data.
func newDecoder(data []byte, start int, opt options) (*decoder, error) {
	br := &bitReader{data: data, pos: start, bits: 0, n: 0, eof: false}
	if !br.fill() {
		return nil, ErrTruncated
	}

	lengths, longSym, bias := smallTable(), smallSym, smallBias
	if opt.large {
		lengths, longSym, bias = largeTable(), largeSym, largeBias
	}

	return &decoder{
		br:      br,
		opt:     opt,
		lengths: lengths,
		offsets: offsetTable(),
		longSym: longSym,
		bias:    bias,
		ml2Sym:  longSym + 1, // a two byte match, with the offset high bits of zero
		out:     make([]byte, 0, outCap),
	}, nil
}

// decode decompresses PKLITE data starting at start using opt.
// It returns the decoded bytes and the offset after the compressed stream.
func decode(data []byte, start int, opt options) ([]byte, int, error) {
	d, err := newDecoder(data, start, opt)
	if err != nil {
		return nil, 0, err
	}

	for {
		flag := d.br.bit()
		if d.br.eof {
			return nil, 0, ErrTruncated
		}
		var done bool
		if flag == 0 {
			err = d.literal()
		} else {
			done, err = d.match()
		}
		if err != nil {
			return nil, 0, err
		}
		if done {
			return d.out, d.br.pos, nil
		}
	}
}

// literal reads one literal byte and appends it to out.
func (d *decoder) literal() error {
	c, ok := d.br.byte()
	if !ok {
		return ErrTruncated
	}

	if d.opt.extra {
		c ^= d.br.n
	}
	if len(d.out) >= MaxSize {
		return ErrCorrupt
	}
	d.out = append(d.out, c)
	return nil
}

// match decodes a length and distance pair to
// reports true when the end-of-stream marker is reached.
func (d *decoder) match() (bool, error) {
	length, highBits, done, err := d.length()
	if err != nil || done {
		return done, err
	}
	if length == 0 {
		return false, nil
	}

	dist, err := d.distance(highBits)
	if err != nil {
		return false, err
	}
	return false, d.history(dist, length)
}

// length decodes a match length symbol and any trailing special byte.
func (d *decoder) length() (length int, highBits, done bool, err error) {
	sym, err := d.br.symbol(d.lengths)
	if err != nil {
		return 0, false, false, err
	}

	switch {
	case sym < d.longSym:
		return sym + minMatch, false, false, nil
	case sym == d.longSym:
		length, done, err = d.longLength()
		return length, false, done, err
	case sym == d.ml2Sym:
		return shortMatch, true, false, nil
	default:
		return 0, false, false, ErrCorrupt
	}
}

// longLength reads the extra byte for a long match or special control code.
func (d *decoder) longLength() (length int, done bool, err error) {
	b, ok := d.br.byte()
	if !ok {
		return 0, false, ErrTruncated
	}
	switch {
	case b == codeStop:
		return 0, true, nil
	case b == codeSegSep && d.opt.large:
		return 0, false, nil
	case b >= codeSpecial:
		return 0, false, fmt.Errorf(format,
			fmt.Sprintf("unsupported code 0x%02x", b), ErrCorrupt)
	default:
		return int(b) + d.bias, false, nil
	}
}

// distance reads the lookback distance for the current match.
func (d *decoder) distance(highBits bool) (int, error) {
	var hi int
	if !highBits {
		var err error
		hi, err = d.br.symbol(d.offsets)
		if err != nil {
			return 0, err
		}
	}

	lo, ok := d.br.byte()
	if !ok {
		return 0, ErrTruncated
	}
	return hi<<8 | int(lo), nil
}

// history appends length bytes copied from dist bytes back in out.
func (d *decoder) history(dist, length int) error {
	if len(d.out)+length > MaxSize {
		return ErrCorrupt
	}

	if d.opt.prehistory && dist == len(d.out)+1 {
		// the v1.00 beta may copy from an implied zero byte before the data.
		d.out = append(d.out, 0)
		length--
		dist = len(d.out)
	}
	if dist == 0 || dist > len(d.out) {
		return fmt.Errorf(format,
			fmt.Sprintf("distance %d with %d bytes written", dist, len(d.out)), ErrCorrupt)
	}

	for range length {
		d.out = append(d.out, d.out[len(d.out)-dist])
	}
	return nil
}
