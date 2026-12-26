// Package dms reads Amiga Disk Masher System floppy disk images.
//
// It extracts archive metadata, disk tracks, BBS banners, and FILE_ID.DIZ text.
// It can also recover the key for password protected archives.
//
// DMS was created by SDS Software in 1989 and became the standard format for
// sharing compressed Commodore Amiga floppy disks on bulletin boards. It
// replaced the earlier Warp format and stored each track independently using
// one of seven compression modes:
//   - None (0)
//   - Simple (1)
//   - Quick (2)
//   - Medium (3)
//   - Deep (4)
//   - Heavy1 (5)
//   - Heavy2 (6)
//
// Format references:
//   - [xDMS] v1.3 by Andre Rodrigues de la Rocha (public domain unpacker)
//   - [Archive Team] DMS format summary
//
// [xDMS]: https://github.com/timofonic-retro/xdms
// [Archive Team]: https://fileformats.archiveteam.org/wiki/DMS
package dms

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	"github.com/bengarrett/library/crc16"
)

var (
	ErrInvalid     = errors.New("dms: invalid archive")
	ErrEncrypted   = errors.New("dms: encrypted archive")
	ErrUnsupported = errors.New("dms: unsupported compression mode")
)

const (
	// Header sizes in bytes.
	headerSize = 56
	trackSize  = 20
	magicSize  = 4

	// Archive header offsets.
	infoOff     = 0x0A // 16-bit geninfo flags (xDMS b1[10..11])
	dateOff     = 0x0C
	trackLoOff  = 0x10
	trackHiOff  = 0x12
	packedOff   = 0x14
	unpackedOff = 0x18
	cpuOff      = 0x20
	cpuRevOff   = 0x22
	computerOff = 0x24
	osOff       = 0x26
	creatorOff  = 0x2E
	diskTypeOff = 0x32 // 16-bit disk type (xDMS b1[50..51])
	modeOff     = 0x34

	// InfoNoZero and the following constants define archive info flag bits
	// (from xDMS geninfo at offset 0x0A).
	InfoNoZero     = 1 << 0
	InfoEncrypted  = 1 << 1
	InfoAppends    = 1 << 2
	InfoBanner     = 1 << 3
	InfoHD         = 1 << 4
	InfoMSDOS      = 1 << 5
	InfoDevFixed   = 1 << 6
	InfoRegistered = 1 << 7
	InfoFileID     = 1 << 8

	// Track header offsets.
	trackNumOff   = 2
	trackPackOff  = 6
	trackRLEOff   = 8
	trackUnpOff   = 10
	trackFlagsOff = 12
	trackModeOff  = 13
	trackUSumOff  = 14

	// Special track numbers.
	trackFileID = 0xFFFE
	trackBanner = 0xFFFF

	// Floppy geometry.
	ddTrackSize = 11 * 512 * 2 // 11264 bytes (double-sided DD)
	hdTrackSize = 22 * 512 * 2 // 22528 bytes (double-sided HD)
	maxTracks   = 80

	maxTrackBytes = 64 * 1024

	format = "dms %s: %w"
)

// Mode identifies the compression method of an archive or track.
type Mode byte

const (
	Store Mode = iota
	RLE
	Quick
	Medium
	Deep
	Heavy1
	Heavy2
)

// String returns the name of the compression mode.
func (m Mode) String() string {
	switch m {
	case Store:
		return "none"
	case RLE:
		return "simple"
	case Quick:
		return "quick"
	case Medium:
		return "medium"
	case Deep:
		return "deep"
	case Heavy1:
		return "heavy1"
	case Heavy2:
		return "heavy2"
	default:
		return fmt.Sprintf("unknown(%d)", m)
	}
}

// DiskType identifies the disk format code stored at header offset 0x32.
type DiskType uint16

const (
	DiskOFS0    DiskType = 0 // AmigaOS 1.0 OFS (or non-DOS)
	DiskOFS     DiskType = 1 // AmigaOS 1.0 OFS (or non-DOS)
	DiskFFS     DiskType = 2 // AmigaOS 2.0 FFS
	DiskOFSIntl DiskType = 3 // AmigaOS 3.0 OFS / International
	DiskFFSIntl DiskType = 4 // AmigaOS 3.0 FFS / International
	DiskOFSDC   DiskType = 5 // AmigaOS 3.0 OFS / Dir Cache
	DiskFFSDC   DiskType = 6 // AmigaOS 3.0 FFS / Dir Cache
	DiskFMS     DiskType = 7 // FMS Amiga System File
)

// String returns the name of the disk format.
func (d DiskType) String() string {
	switch d {
	case DiskOFS0, DiskOFS:
		return "AmigaOS 1.0 OFS"
	case DiskFFS:
		return "AmigaOS 2.0 FFS"
	case DiskOFSIntl:
		return "AmigaOS 3.0 OFS / International"
	case DiskFFSIntl:
		return "AmigaOS 3.0 FFS / International"
	case DiskOFSDC:
		return "AmigaOS 3.0 OFS / Dir Cache"
	case DiskFFSDC:
		return "AmigaOS 3.0 FFS / Dir Cache"
	case DiskFMS:
		return "FMS Amiga System File"
	default:
		return fmt.Sprintf("unknown(%d)", d)
	}
}

// Header holds metadata from the DMS archive header.
type Header struct {
	Info         uint32    // archive flags (InfoNoZero..InfoFileID)
	Modified     time.Time // creation time in UTC, zero if unset
	TrackLo      uint16    // first track stored
	TrackHi      uint16    // last track stored
	PackedSize   uint32    // total compressed size in bytes
	UnpackedSize uint32    // total uncompressed size in bytes
	CPU          uint16    // processor family code
	CPURev       uint16    // processor revision code
	Computer     uint16    // Amiga model code
	OS           uint16    // Kickstart version code
	DiskType     DiskType  // disk format code
	CreatorVer   uint16    // DMS version in hundredths (e.g. 111 is v1.11)
	// DiskSize mirrors UnpackedSize (offset 0x30 previously overlapped DiskType at 0x32).
	//
	// Deprecated: use UnpackedSize instead.
	DiskSize uint32
	Mode     Mode // compression mode used
}

// Encrypted reports whether the archive is password-protected.
func (h Header) Encrypted() bool {
	return h.Info&InfoEncrypted != 0
}

// Image holds the archive header, decompressed disk data, banners, and FILE_ID.DIZ.
type Image struct {
	Header  Header
	Data    []byte
	Banners []string
	FileID  string   // first FILE_ID.DIZ text block found, if any
	FileIDs []string // all FILE_ID.DIZ text blocks found
}

const signature = "DMS!"

// parseHeader checks the DMS signature and reads the archive header fields.
func parseHeader(buf [headerSize]byte) (Header, error) {
	if string(buf[:magicSize]) != signature {
		return Header{}, ErrInvalid
	}
	rawMode := binary.BigEndian.Uint16(buf[modeOff : modeOff+2])
	var mode Mode
	if rawMode <= math.MaxUint8 {
		mode = Mode(rawMode)
	} else {
		mode = Mode(math.MaxUint8)
	}
	var modified time.Time
	if rawDate := binary.BigEndian.Uint32(buf[dateOff : dateOff+4]); rawDate != 0 {
		modified = time.Unix(int64(rawDate), 0).UTC()
	}
	unpacked := binary.BigEndian.Uint32(buf[unpackedOff : unpackedOff+4])
	return Header{
		Info:         uint32(binary.BigEndian.Uint16(buf[infoOff : infoOff+2])),
		Modified:     modified,
		TrackLo:      binary.BigEndian.Uint16(buf[trackLoOff : trackLoOff+2]),
		TrackHi:      binary.BigEndian.Uint16(buf[trackHiOff : trackHiOff+2]),
		PackedSize:   binary.BigEndian.Uint32(buf[packedOff : packedOff+4]),
		UnpackedSize: unpacked,
		CPU:          binary.BigEndian.Uint16(buf[cpuOff : cpuOff+2]),
		CPURev:       binary.BigEndian.Uint16(buf[cpuRevOff : cpuRevOff+2]),
		Computer:     binary.BigEndian.Uint16(buf[computerOff : computerOff+2]),
		OS:           binary.BigEndian.Uint16(buf[osOff : osOff+2]),
		DiskType:     DiskType(binary.BigEndian.Uint16(buf[diskTypeOff : diskTypeOff+2])),
		CreatorVer:   binary.BigEndian.Uint16(buf[creatorOff : creatorOff+2]),
		DiskSize:     unpacked,
		Mode:         mode,
	}, nil
}

// ReadHeader reads the DMS archive header from r.
func ReadHeader(r io.Reader) (Header, error) {
	var buf [headerSize]byte
	_, err := io.ReadFull(r, buf[:])
	if err != nil {
		if eof(err) {
			return Header{}, ErrInvalid
		}
		return Header{}, fmt.Errorf(format, "read header", err)
	}
	return parseHeader(buf)
}

// Open opens the named DMS file and reads its header, banners, FILE_ID.DIZ, and disk data.
func Open(name string) (*Image, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf(format, "open", err)
	}
	defer f.Close()
	return Read(f)
}

// OpenWithPassword opens the named DMS file and decrypts it with password if encrypted.
func OpenWithPassword(name, password string) (*Image, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf(format, "open", err)
	}
	defer f.Close()
	return ReadWithPassword(f, password)
}

// Read reads the DMS header, banners, FILE_ID.DIZ, and decompressed disk tracks from r.
func Read(r io.Reader) (*Image, error) {
	hdr, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	if hdr.Encrypted() {
		return nil, ErrEncrypted
	}
	return readImage(r, hdr, nil)
}

// ReadWithPassword reads and decrypts a DMS archive from r using password when encrypted.
func ReadWithPassword(r io.Reader, password string) (*Image, error) {
	hdr, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	var key *uint16
	if hdr.Encrypted() {
		seed := crc16.Checksum([]byte(password))
		key = &seed
	}
	return readImage(r, hdr, key)
}

func readImage(r io.Reader, hdr Header, key *uint16) (*Image, error) {
	out, err := tracks(r, hdr, key)
	if err != nil {
		return nil, err
	}
	return &Image{
		Header:  hdr,
		Data:    out.disk,
		Banners: out.banners,
		FileID:  firstFileID(out.fileIDs),
		FileIDs: out.fileIDs,
	}, nil
}

// decryptBytes decrypts a DMS track payload in place and advances the rolling key.
func decryptBytes(data []byte, key *uint16) {
	k := *key
	for i, c := range data {
		data[i] = c ^ byte(k&byteMask)
		k = (k >> 1) + uint16(c)
	}
	*key = k
}

// ReadBanners reads all embedded banner blocks from r.
func ReadBanners(r io.Reader) ([]string, error) {
	hdr, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	if hdr.Encrypted() {
		return nil, ErrEncrypted
	}
	out, err := textTracks(r, true, false)
	if err != nil {
		return nil, err
	}
	return out.banners, nil
}

// ReadFileID reads the first embedded FILE_ID.DIZ text from r.
func ReadFileID(r io.Reader) (string, error) {
	ids, err := ReadFileIDs(r)
	if err != nil {
		return "", err
	}
	return firstFileID(ids), nil
}

// ReadFileIDs reads all embedded FILE_ID.DIZ text blocks from r.
func ReadFileIDs(r io.Reader) ([]string, error) {
	hdr, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	if hdr.Encrypted() {
		return nil, ErrEncrypted
	}
	out, err := textTracks(r, false, true)
	if err != nil {
		return nil, err
	}
	return out.fileIDs, nil
}

func firstFileID(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

type trackHeader struct {
	num     uint16 // track number, or 0xFFFE / 0xFFFF for text blocks
	packLen int    // compressed size in bytes
	rleLen  int    // size before final run-length unpacking
	unpLen  int    // final uncompressed size in bytes
	flags   byte   // track control flags
	mode    Mode   // compression mode for this track
	usum    uint16 // uncompressed byte checksum
}

// readTrackHeader reads the next track header from r, returning io.EOF at the end of the archive.
func readTrackHeader(r io.Reader) (*trackHeader, error) {
	var trk [trackSize]byte
	_, err := io.ReadFull(r, trk[:])
	if err != nil {
		if eof(err) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf(format, "read track header", err)
	}
	if trk[0] != 'T' || trk[1] != 'R' {
		return nil, io.EOF
	}
	return &trackHeader{
		num:     binary.BigEndian.Uint16(trk[trackNumOff : trackNumOff+2]),
		packLen: int(binary.BigEndian.Uint16(trk[trackPackOff : trackPackOff+2])),
		rleLen:  int(binary.BigEndian.Uint16(trk[trackRLEOff : trackRLEOff+2])),
		unpLen:  int(binary.BigEndian.Uint16(trk[trackUnpOff : trackUnpOff+2])),
		flags:   trk[trackFlagsOff],
		mode:    Mode(trk[trackModeOff]),
		usum:    binary.BigEndian.Uint16(trk[trackUSumOff : trackUSumOff+2]),
	}, nil
}

// eof reports whether err marks the end of the archive stream.
// Track reads treat unexpected EOF as a clean stop to tolerate trailing BBS
// padding or short tails common in real-world DMS files; ReadHeader rejects it.
func eof(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// decode reads the track's data from r and unpacks it using the track header settings.
func (th *trackHeader) decode(r io.Reader, state *decoder, skipUnsupported bool, key *uint16) ([]byte, bool, error) {
	raw := make([]byte, th.packLen)
	_, err := io.ReadFull(r, raw)
	if err != nil {
		if eof(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf(format, "read track data", err)
	}
	if key != nil {
		decryptBytes(raw, key)
	}
	decoded, err := state.decode(raw, th)
	if err != nil {
		if skipUnsupported && errors.Is(err, ErrUnsupported) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("track %d (%s, flags=%#x): %w", th.num, th.mode, th.flags, err)
	}
	return decoded, true, nil
}

// matches reports whether the track holds a requested banner or FILE_ID.DIZ block.
func (th *trackHeader) matches(wantBanners, wantFileID bool) bool {
	if th.packLen == 0 {
		return false
	}
	return (wantBanners && th.num == trackBanner) || (wantFileID && th.num == trackFileID)
}

func newDecoder() *decoder {
	return &decoder{
		q: nil,
		m: nil,
		d: nil,
		h: nil,
	}
}

// meta reports whether the track holds a banner or FILE_ID.DIZ text block.
func (th *trackHeader) meta() bool {
	return th.num == trackBanner || th.num == trackFileID
}

// trackCollector gathers decoded text blocks and floppy tracks as the archive is read.
type trackCollector struct {
	banners    []string // collected BBS banner text blocks
	fileIDs    []string // collected FILE_ID.DIZ text blocks
	disk       []byte   // unpacked floppy disk image bytes
	trackBytes int      // uncompressed size of a single disk track
}

// add stores a decoded track as a banner, FILE_ID.DIZ, or floppy track.
func (c *trackCollector) add(num uint16, decoded []byte) {
	if len(decoded) == 0 {
		return
	}
	if num == trackBanner {
		c.banners = append(c.banners, string(decoded))
		return
	}
	if num == trackFileID {
		c.fileIDs = append(c.fileIDs, string(decoded))
		return
	}
	c.copy(num, decoded)
}

// copy an unpacked floppy track into the disk image buffer.
func (c *trackCollector) copy(num uint16, decoded []byte) {
	if c.disk == nil {
		if len(decoded) == hdTrackSize {
			c.trackBytes = hdTrackSize
		}
		c.disk = make([]byte, maxTracks*c.trackBytes)
	}
	off := int(num) * c.trackBytes
	if off+c.trackBytes <= len(c.disk) {
		copy(c.disk[off:off+c.trackBytes], decoded)
	}
}

// skippable reports whether the track is neither text nor a normal floppy track.
func (th *trackHeader) skippable() bool {
	return !th.meta() && int(th.num) >= maxTracks
}

// tracks reads every banner, FILE_ID.DIZ, and floppy track from r.
func tracks(r io.Reader, hdr Header, key *uint16) (trackCollector, error) {
	trackBytes := ddTrackSize
	if hdr.Info&InfoHD != 0 {
		trackBytes = hdTrackSize
	}
	out := trackCollector{
		banners:    nil,
		fileIDs:    nil,
		disk:       nil,
		trackBytes: trackBytes,
	}
	var state decoder

	for {
		th, err := readTrackHeader(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return trackCollector{}, err
		}
		if th.packLen == 0 {
			continue
		}

		if th.skippable() {
			skipErr := skipTrack(r, th.packLen, key)
			if eof(skipErr) {
				break
			}
			if skipErr != nil {
				return trackCollector{}, skipErr
			}
			continue
		}

		trackState := &state
		if th.meta() {
			trackState = newDecoder()
		}
		decoded, ok, err := th.decode(r, trackState, th.meta(), key)
		if err != nil {
			return trackCollector{}, err
		}
		if !ok {
			break
		}
		// Don't reject tracks on bad usum; real-world dumps and patched banners often have wrong checksums.
		// key.go still checks usum when testing decryption keys.
		out.add(th.num, decoded)
	}

	return out, nil
}

// textTracks reads the requested banner and FILE_ID.DIZ blocks from r.
func textTracks(r io.Reader, wantBanners, wantFileID bool) (trackCollector, error) {
	var out trackCollector

	for {
		th, err := readTrackHeader(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return trackCollector{}, err
		}

		if !th.matches(wantBanners, wantFileID) {
			skipErr := skipBytes(r, int64(th.packLen))
			if eof(skipErr) {
				break
			}
			if skipErr != nil {
				return trackCollector{}, skipErr
			}
			continue
		}

		decoded, ok, err := th.decode(r, newDecoder(), true, nil)
		if err != nil {
			return trackCollector{}, err
		}
		if !ok {
			break
		}
		out.add(th.num, decoded)
	}

	return out, nil
}

// skipTrack moves past a skipped track payload, advancing key when encrypted.
func skipTrack(r io.Reader, n int, key *uint16) error {
	if key == nil {
		return skipBytes(r, int64(n))
	}
	raw := make([]byte, n)
	_, err := io.ReadFull(r, raw)
	if err != nil {
		return fmt.Errorf(format, "skip track", err)
	}
	decryptBytes(raw, key)
	return nil
}

// skipBytes moves past n bytes in r, seeking when supported.
func skipBytes(r io.Reader, n int64) error {
	if n <= 0 {
		return nil
	}
	if s, ok := r.(io.Seeker); ok {
		_, err := s.Seek(n, io.SeekCurrent)
		if err != nil {
			return fmt.Errorf(format, "seek track", err)
		}
		return nil
	}
	_, err := io.CopyN(io.Discard, r, n)
	if err != nil {
		return fmt.Errorf(format, "skip track", err)
	}
	return nil
}
