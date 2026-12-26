// Package zipcrypto decrypts traditional PKWARE ZipCrypto streams from ZIP archives.
//
// Introduced with PKZIP 2.0 in the early 1990s (APPNOTE.TXT Section 6.1),
// ZipCrypto is a legacy byte-at-a-time stream cipher flagged by general-purpose
// bit 0 on a ZIP entry. It is distinct from WinZip AES encryption and is
// cryptographically broken (known-plaintext attacks recover the internal keys
// quickly); use it only to read existing legacy archives.
//
// Go's [archive/zip] does not handle encrypted entries, though [zip.File.OpenRaw]
// exposes the raw encrypted payload. Use [OpenRaw] to decrypt an entry's raw
// stream and pass the returned reader to the matching decompressor (for example
// [compress/flate], [github.com/bengarrett/library/zip/unshrink],
// [github.com/bengarrett/library/zip/expand],
// [github.com/bengarrett/library/zip/explode], or
// [github.com/bengarrett/library/zip/dcl]).
//
// [APPNOTE.TXT]: https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT
package zipcrypto

import (
	"archive/zip"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

var (
	// ErrNotEncrypted is returned by [OpenRaw] when the ZIP entry does not have
	// the traditional encryption flag set.
	ErrNotEncrypted = errors.New("zipcrypto: entry is not encrypted")

	// ErrPassword is returned when the 12-byte encryption header check byte
	// does not match the expected value. Because it is a 1-byte check, roughly
	// 1 in 256 wrong passwords may pass and fail later during decompression or
	// CRC-32 verification.
	ErrPassword = errors.New("zipcrypto: incorrect password")

	// ErrFormat is returned when the encryption header is shorter than 12 bytes.
	ErrFormat = errors.New("zipcrypto: truncated encryption header")
)

const (
	flagEncrypted = 1 << 0 // general-purpose bit 0: traditional encryption
	flagDataDesc  = 1 << 3 // general-purpose bit 3: trailing data descriptor
	headerSize    = 12     // size of the ZipCrypto encryption header in bytes

	initKey0 = 0x12345678
	initKey1 = 0x23456789
	initKey2 = 0x34567890
	keyMult  = 134775813

	byteShift   = 8
	msbShift    = 24
	byteMask    = 0xFF
	uint16Mask  = 0xFFFF
	decryptMask = 2
)

// Reader decrypts a ZipCrypto-encrypted byte stream.
type Reader struct {
	r  io.Reader
	k0 uint32
	k1 uint32
	k2 uint32
}

// IsEncrypted reports whether f has the traditional ZipCrypto encryption flag set.
func IsEncrypted(f *zip.File) bool {
	return f != nil && f.Flags&flagEncrypted != 0
}

// CheckByte returns the expected final byte of the 12-byte ZipCrypto header.
// When general-purpose bit 3 (data descriptor) is set, the high byte of the
// raw MS-DOS modification time is used; otherwise the high byte of CRC-32 is used.
func CheckByte(f *zip.File) byte {
	if f.Flags&flagDataDesc != 0 {
		return byte(f.ModifiedTime >> byteShift)
	}
	return byte(f.CRC32 >> msbShift)
}

// OpenRaw opens f's raw encrypted payload via [zip.File.OpenRaw] and returns a
// [Reader] that yields the decrypted (still compressed) byte stream.
func OpenRaw(f *zip.File, password string) (*Reader, error) {
	if !IsEncrypted(f) {
		return nil, ErrNotEncrypted
	}
	raw, err := f.OpenRaw()
	if err != nil {
		return nil, fmt.Errorf("zipcrypto open raw: %w", err)
	}
	return NewReader(raw, password, CheckByte(f))
}

// NewReader initializes the ZipCrypto cipher with password, reads and decrypts
// the 12-byte encryption header from r, and validates its final byte against check.
func NewReader(r io.Reader, password string, check byte) (*Reader, error) {
	zr := &Reader{
		r:  r,
		k0: initKey0,
		k1: initKey1,
		k2: initKey2,
	}
	for i := range len(password) {
		zr.updateKeys(password[i])
	}

	var hdr [headerSize]byte
	_, err := io.ReadFull(r, hdr[:])
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrFormat
		}
		return nil, fmt.Errorf("zipcrypto read header: %w", err)
	}

	for i := range hdr {
		plain := hdr[i] ^ zr.decryptByte()
		zr.updateKeys(plain)
		hdr[i] = plain
	}

	if hdr[headerSize-1] != check {
		return nil, ErrPassword
	}
	return zr, nil
}

// Read reads encrypted bytes from the underlying reader and decrypts them into p.
func (r *Reader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	for i := range n {
		plain := p[i] ^ r.decryptByte()
		r.updateKeys(plain)
		p[i] = plain
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	if err != nil {
		return n, fmt.Errorf("zipcrypto read: %w", err)
	}
	return n, nil
}

// Close implements [io.Closer]. It does not close the underlying reader.
func (r *Reader) Close() error {
	return nil
}

func (r *Reader) decryptByte() byte {
	// APPNOTE.TXT Section 6.1: temp is 16-bit unsigned (k2 & 0xffff) | 2.
	temp := (r.k2 & uint16Mask) | decryptMask
	return byte(((temp * (temp ^ 1)) >> byteShift) & byteMask)
}

func (r *Reader) updateKeys(b byte) {
	r.k0 = rawCRC32(r.k0, b)
	r.k1 += r.k0 & byteMask
	r.k1 = r.k1*keyMult + 1
	r.k2 = rawCRC32(r.k2, byte(r.k1>>msbShift))
}

// rawCRC32 advances a CRC-32 state by one byte without the standard IEEE
// pre/post bitwise inversion, matching PKWARE APPNOTE.TXT Section 6.1.
func rawCRC32(crc uint32, b byte) uint32 {
	return (crc >> byteShift) ^ crc32.IEEETable[(crc^uint32(b))&byteMask]
}
