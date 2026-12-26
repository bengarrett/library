package dms_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bengarrett/library/crc16"
	"github.com/bengarrett/library/disk/dms"
	"github.com/nalgeon/be"
)

const (
	hdrLen      = 56
	trkHdrLen   = 20
	trkNumStart = 2
	trkNumEnd   = 4
	trkFileID   = 0xFFFE
	trkBanner   = 0xFFFF
	packStart   = 6
	packEnd     = 8
	rleStart    = 8
	rleEnd      = 10
	unpStart    = 10
	unpEnd      = 12
	modeIdx     = 13
	modeStore   = 0
	modeRLE     = 1
	modeQuick   = 2
	modeMedium  = 3
	modeDeep    = 4
	modeHeavy1  = 5
	modeHeavy2  = 6
	modeUnknown = 7
)

const flagsIdx = 12

func toUint16(t *testing.T, v int) uint16 {
	t.Helper()
	if v < 0 || v > math.MaxUint16 {
		t.Fatalf("value out of uint16 range: %d", v)
		return 0
	}
	return uint16(v & math.MaxUint16)
}

func buildHeader(info uint32, mode uint16) []byte {
	hdr := make([]byte, hdrLen)
	copy(hdr, "DMS!")
	binary.BigEndian.PutUint32(hdr[0x08:0x0C], info)
	binary.BigEndian.PutUint16(hdr[0x10:0x12], 0)
	binary.BigEndian.PutUint16(hdr[0x12:0x14], 79)
	binary.BigEndian.PutUint32(hdr[0x18:0x1C], 901120)
	binary.BigEndian.PutUint16(hdr[0x2E:0x30], 111)
	binary.BigEndian.PutUint16(hdr[0x34:0x36], mode)
	return hdr
}

func appendTrack(t *testing.T, dst []byte, track uint16, mode byte, payload []byte, unpLen int) []byte {
	t.Helper()
	trk := make([]byte, trkHdrLen)
	trk[0] = 'T'
	trk[1] = 'R'
	binary.BigEndian.PutUint16(trk[trkNumStart:trkNumEnd], track)
	binary.BigEndian.PutUint16(trk[packStart:packEnd], toUint16(t, len(payload)))
	binary.BigEndian.PutUint16(trk[rleStart:rleEnd], toUint16(t, unpLen))
	binary.BigEndian.PutUint16(trk[unpStart:unpEnd], toUint16(t, unpLen))
	trk[modeIdx] = mode
	dst = append(dst, trk...)
	return append(dst, payload...)
}

func buildDMS(t *testing.T, track uint16, mode byte, payload []byte, unpLen int) []byte {
	t.Helper()
	return appendTrack(t, buildHeader(0, uint16(mode)), track, mode, payload, unpLen)
}

func TestReadHeader(t *testing.T) {
	t.Parallel()

	hdr, err := dms.ReadHeader(bytes.NewReader(buildHeader(0, modeRLE)))
	be.Err(t, err, nil)
	be.Equal(t, hdr.TrackLo, uint16(0))
	be.Equal(t, hdr.TrackHi, uint16(79))
	be.Equal(t, hdr.UnpackedSize, uint32(901120))
	be.Equal(t, hdr.CreatorVer, uint16(111))
	be.Equal(t, hdr.Mode, dms.RLE)
	be.Equal(t, hdr.Mode.String(), "simple")
	be.Equal(t, hdr.Encrypted(), false)
}

func TestEncrypted(t *testing.T) {
	t.Parallel()

	data := buildHeader(0x02, modeStore)
	_, err := dms.Read(bytes.NewReader(data))
	be.True(t, errors.Is(err, dms.ErrEncrypted))

	_, err = dms.ReadBanners(bytes.NewReader(data))
	be.True(t, errors.Is(err, dms.ErrEncrypted))

	_, err = dms.ReadFileID(bytes.NewReader(data))
	be.True(t, errors.Is(err, dms.ErrEncrypted))
}

func encryptPayload(plain []byte, key *uint16) []byte {
	enc := make([]byte, len(plain))
	k := *key
	for i, b := range plain {
		c := b ^ byte(k&0xFF)
		enc[i] = c
		k = (k >> 1) + uint16(c)
	}
	*key = k
	return enc
}

func TestReadWithPassword(t *testing.T) {
	t.Parallel()

	key := crc16.Checksum([]byte("secret"))
	track0 := encryptPayload([]byte("DOS\x00"), &key)
	track1 := encryptPayload([]byte{0x90, 0x04, 'Z'}, &key)

	data := buildHeader(0x02, modeRLE)
	data = appendTrack(t, data, 0, modeStore, track0, len(track0))
	data = appendTrack(t, data, 1, modeRLE, track1, 4)

	_, err := dms.Read(bytes.NewReader(data))
	be.True(t, errors.Is(err, dms.ErrEncrypted))

	img, err := dms.ReadWithPassword(bytes.NewReader(data), "secret")
	be.Err(t, err, nil)
	const ddTrack = 11 * 512 * 2
	be.Equal(t, string(img.Data[:4]), "DOS\x00")
	be.Equal(t, string(img.Data[ddTrack:ddTrack+4]), "ZZZZ")

	_, err = dms.ReadWithPassword(bytes.NewReader(data), "wrong")
	be.True(t, errors.Is(err, dms.ErrInvalid))
}

func TestRecoverKeyAndReadWithKey(t *testing.T) {
	t.Parallel()

	const wantKey uint16 = 0xA089
	plain := append([]byte{0x90, 0x05, 'X'}, []byte("ABCDEFGHIJKLMNOPQRST")...)
	want := append([]byte("XXXXX"), []byte("ABCDEFGHIJKLMNOPQRST")...)
	var wantSum uint16
	for _, b := range want {
		wantSum += uint16(b)
	}
	k := wantKey
	enc := encryptPayload(plain, &k)

	data := buildHeader(0x02, modeRLE)
	data = appendTrack(t, data, 0, modeRLE, enc, len(want))
	// Store uncompressed checksum at track header bytes 14:16.
	binary.BigEndian.PutUint16(data[hdrLen+14:hdrLen+16], wantSum)

	gotKey, err := dms.RecoverKey(bytes.NewReader(data))
	be.Err(t, err, nil)
	be.Equal(t, gotKey, wantKey)

	img, err := dms.ReadWithKey(bytes.NewReader(data), gotKey)
	be.Err(t, err, nil)
	be.Equal(t, string(img.Data[:len(want)]), string(want))

	// Unencrypted archive returns 0, nil.
	plainData := buildDMS(t, 0, modeStore, []byte("DOS\x00"), 4)
	k0, err := dms.RecoverKey(bytes.NewReader(plainData))
	be.Err(t, err, nil)
	be.Equal(t, k0, uint16(0))
}

func TestReadBanners(t *testing.T) {
	t.Parallel()

	rlePayload := []byte{'A', 0x90, 0x05, '-', 'B'}

	tests := []struct {
		name    string
		data    []byte
		want    []string
		wantErr error
	}{
		{"stored banner", buildDMS(t, trkBanner, modeStore, []byte("hello dms"), 9), []string{"hello dms"}, nil},
		{"rle banner", buildDMS(t, trkBanner, modeRLE, rlePayload, 7), []string{"A-----B"}, nil},
		{"rle escape literal", buildDMS(t, trkBanner, modeRLE, []byte{'X', 0x90, 0x00, 'Y'}, 3), []string{"X\x90Y"}, nil},
		{"rle long run", buildDMS(t, trkBanner, modeRLE, []byte{0x90, 0xFF, 'Z', 0x00, 0x04}, 4), []string{"ZZZZ"}, nil},
		{"rle length mismatch", buildDMS(t, trkBanner, modeRLE, rlePayload, 99), nil, dms.ErrInvalid},
		{"unsupported mode skipped", buildDMS(t, trkBanner, modeUnknown, []byte{1, 2, 3}, 10), nil, nil},
		{"no banner track", buildDMS(t, 0, modeStore, []byte("track0"), 6), nil, nil},
		{"invalid", []byte("not a dms archive"), nil, dms.ErrInvalid},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := dms.ReadBanners(bytes.NewReader(tt.data))
			if tt.wantErr != nil {
				be.True(t, errors.Is(err, tt.wantErr))
				return
			}
			be.Err(t, err, nil)
			be.Equal(t, got, tt.want)
		})
	}
}

func TestReadMultipleBannersAndFileID(t *testing.T) {
	t.Parallel()

	data := buildDMS(t, trkBanner, modeStore, []byte("first"), 5)
	data = appendTrack(t, data, 0, modeStore, []byte("disk-track-data"), 15)
	data = appendTrack(t, data, trkFileID, modeStore, []byte("FILE ID TEXT"), 12)
	data = appendTrack(t, data, trkBanner, modeStore, []byte("second"), 6)

	img, err := dms.Read(bytes.NewReader(data))
	be.Err(t, err, nil)
	be.Equal(t, img.Banners, []string{"first", "second"})
	be.Equal(t, img.FileID, "FILE ID TEXT")

	diz, err := dms.ReadFileID(bytes.NewReader(data))
	be.Err(t, err, nil)
	be.Equal(t, diz, "FILE ID TEXT")
}

type nonSeeker struct {
	r io.Reader
}

func (n nonSeeker) Read(p []byte) (int, error) {
	count, err := n.r.Read(p)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return count, io.EOF
		}
		return count, fmt.Errorf("read: %w", err)
	}
	return count, nil
}

func TestSkipNonSeeker(t *testing.T) {
	t.Parallel()

	data := buildDMS(t, 0, modeStore, []byte("disk-track-data"), 15)
	data = appendTrack(t, data, trkBanner, modeStore, []byte("after"), 5)

	got, err := dms.ReadBanners(nonSeeker{r: bytes.NewReader(data)})
	be.Err(t, err, nil)
	be.Equal(t, got, []string{"after"})
}

type bitWriter struct {
	buf []byte
	cur byte
	cnt uint
}

func (w *bitWriter) writeBits(v uint32, n uint) {
	for i := int(n) - 1; i >= 0; i-- {
		w.cur = (w.cur << 1) | byte((v>>uint(i))&1)
		w.cnt++
		if w.cnt == 8 {
			w.buf = append(w.buf, w.cur)
			w.cur = 0
			w.cnt = 0
		}
	}
}

func (w *bitWriter) bytes() []byte {
	if w.cnt > 0 {
		w.buf = append(w.buf, w.cur<<(8-w.cnt))
		w.cur = 0
		w.cnt = 0
	}
	return w.buf
}

func TestQuickMode(t *testing.T) {
	t.Parallel()

	t.Run("back-reference", func(t *testing.T) {
		t.Parallel()

		// Literals 'A', 'B', then match length=2 (code 0) at distance=1 (byte 1 -> 'A','B').
		var bw bitWriter
		bw.writeBits(1, 1)
		bw.writeBits('A', 8)
		bw.writeBits(1, 1)
		bw.writeBits('B', 8)
		bw.writeBits(0, 1)
		bw.writeBits(0, 2)
		bw.writeBits(1, 8)
		data := buildDMS(t, trkBanner, modeQuick, bw.bytes(), 4)
		got, err := dms.ReadBanners(bytes.NewReader(data))
		be.Err(t, err, nil)
		be.Equal(t, got, []string{"ABAB"})
	})

	t.Run("truncated", func(t *testing.T) {
		t.Parallel()

		data := buildDMS(t, trkBanner, modeQuick, []byte{0x80}, 4)
		_, err := dms.ReadBanners(bytes.NewReader(data))
		be.True(t, errors.Is(err, dms.ErrInvalid))
	})

	t.Run("with rle stage", func(t *testing.T) {
		t.Parallel()

		// QUICK decodes to RLE stream: 'X', 0x90, 0x05, '-' -> "X-----"
		rle := []byte{'X', 0x90, 0x05, '-'}
		var bw bitWriter
		for _, b := range rle {
			bw.writeBits(1, 1)
			bw.writeBits(uint32(b), 8)
		}
		payload := bw.bytes()
		data := buildHeader(0, modeQuick)
		trk := make([]byte, trkHdrLen)
		trk[0] = 'T'
		trk[1] = 'R'
		binary.BigEndian.PutUint16(trk[trkNumStart:trkNumEnd], trkBanner)
		binary.BigEndian.PutUint16(trk[packStart:packEnd], toUint16(t, len(payload)))
		binary.BigEndian.PutUint16(trk[rleStart:rleEnd], toUint16(t, len(rle)))
		binary.BigEndian.PutUint16(trk[unpStart:unpEnd], 6)
		trk[modeIdx] = modeQuick
		data = append(data, trk...)
		data = append(data, payload...)

		got, err := dms.ReadBanners(bytes.NewReader(data))
		be.Err(t, err, nil)
		be.Equal(t, got, []string{"X-----"})
	})
}

func TestMediumMode(t *testing.T) {
	t.Parallel()

	t.Run("back-reference", func(t *testing.T) {
		t.Parallel()

		// Literals 'A', 'B', 'C', then match length=3 (code 0x00, 3 bits)
		// at distance=2 (distCode[0x00]=0, 3 bits=0, then 3 bits=2).
		var bw bitWriter
		for _, b := range []byte("ABC") {
			bw.writeBits(1, 1)
			bw.writeBits(uint32(b), 8)
		}
		bw.writeBits(0, 1)
		bw.writeBits(0, 8) // c=0 -> len = distCode[0]+3 = 3, distLen[0]=3
		bw.writeBits(0, 3) // next 3 bits -> c=0, distCode[0]=0 (dist high=0), distLen[0]=3
		bw.writeBits(2, 3) // next 3 bits -> dist low=2 ('A','B','C')
		data := buildDMS(t, trkBanner, modeMedium, bw.bytes(), 6)
		got, err := dms.ReadBanners(bytes.NewReader(data))
		be.Err(t, err, nil)
		be.Equal(t, got, []string{"ABCABC"})
	})

	t.Run("truncated", func(t *testing.T) {
		t.Parallel()

		data := buildDMS(t, trkBanner, modeMedium, []byte{0x00, 0x00}, 6)
		_, err := dms.ReadBanners(bytes.NewReader(data))
		be.True(t, errors.Is(err, dms.ErrInvalid))
	})
}

func TestDeepMode(t *testing.T) {
	t.Parallel()

	t.Run("truncated", func(t *testing.T) {
		t.Parallel()

		data := buildDMS(t, trkBanner, modeDeep, []byte{0x00}, 4)
		_, err := dms.ReadBanners(bytes.NewReader(data))
		be.True(t, errors.Is(err, dms.ErrInvalid))
	})
}

func TestHeavyMode(t *testing.T) {
	t.Parallel()

	t.Run("reuses trees across tracks", func(t *testing.T) {
		t.Parallel()

		// First track defines single-symbol tree ('B'), second omits flag 0x02 and reuses it.
		var bw bitWriter
		bw.writeBits(0, 9)   // c_tree n=0
		bw.writeBits('B', 9) // literal 'B'
		bw.writeBits(0, 5)   // pt_tree n=0
		bw.writeBits(0, 5)   // position 0
		data := buildDMS(t, 0, modeHeavy1, bw.bytes(), 2)
		data[hdrLen+flagsIdx] = 0x03 // bit 0: keep state, bit 1: read new trees
		data = appendTrack(t, data, 1, modeHeavy1, []byte{0x00}, 3)
		data[len(data)-1-trkHdrLen+flagsIdx] = 0x01 // bit 0: keep state, reuse trees

		img, err := dms.Read(bytes.NewReader(data))
		be.Err(t, err, nil)
		const ddTrack = 11 * 512 * 2
		be.Equal(t, string(img.Data[:2]), "BB")
		be.Equal(t, string(img.Data[ddTrack:ddTrack+3]), "BBB")
	})

	t.Run("truncated", func(t *testing.T) {
		t.Parallel()

		data := buildDMS(t, trkBanner, modeHeavy2, []byte{0x00}, 4)
		data[hdrLen+flagsIdx] = 0x02
		_, err := dms.ReadBanners(bytes.NewReader(data))
		be.True(t, errors.Is(err, dms.ErrInvalid))
	})
}

func TestHeavyEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("single symbol out of range", func(t *testing.T) {
		t.Parallel()

		// Out-of-range char symbol (510 >= 510).
		var bwChar bitWriter
		bwChar.writeBits(0, 9)
		bwChar.writeBits(510, 9)
		data := buildDMS(t, trkBanner, modeHeavy1, bwChar.bytes(), 2)
		data[hdrLen+flagsIdx] = 0x02
		_, err := dms.ReadBanners(bytes.NewReader(data))
		be.True(t, errors.Is(err, dms.ErrInvalid))

		// Valid char symbol, out-of-range pos symbol (14 >= 14).
		var bwPos bitWriter
		bwPos.writeBits(0, 9)
		bwPos.writeBits('A', 9)
		bwPos.writeBits(0, 5)
		bwPos.writeBits(14, 5)
		data = buildDMS(t, trkBanner, modeHeavy1, bwPos.bytes(), 2)
		data[hdrLen+flagsIdx] = 0x02
		_, err = dms.ReadBanners(bytes.NewReader(data))
		be.True(t, errors.Is(err, dms.ErrInvalid))
	})

	t.Run("all zero tree rejected", func(t *testing.T) {
		t.Parallel()

		var bw bitWriter
		bw.writeBits(1, 9) // 1 code, length 0
		bw.writeBits(0, 5)
		data := buildDMS(t, trkBanner, modeHeavy1, bw.bytes(), 2)
		data[hdrLen+flagsIdx] = 0x02
		_, err := dms.ReadBanners(bytes.NewReader(data))
		be.True(t, errors.Is(err, dms.ErrInvalid))
	})

	t.Run("mode switch invalidates reused trees", func(t *testing.T) {
		t.Parallel()

		var bw bitWriter
		bw.writeBits(0, 9)
		bw.writeBits('B', 9)
		bw.writeBits(0, 5)
		bw.writeBits(0, 5)
		data := buildDMS(t, 0, modeHeavy2, bw.bytes(), 2)
		data[hdrLen+flagsIdx] = 0x03
		// Next track switches to modeHeavy1 without newTreesFlag, so reset clears hasTrees
		// and attempts to read new trees from the 1-byte payload -> ErrInvalid.
		data = appendTrack(t, data, 1, modeHeavy1, []byte{0x00}, 2)
		data[len(data)-1-trkHdrLen+flagsIdx] = 0x01
		_, err := dms.Read(bytes.NewReader(data))
		be.True(t, errors.Is(err, dms.ErrInvalid))
	})
}

func TestHeavyBackReference(t *testing.T) {
	t.Parallel()

	var bw bitWriter
	// Char tree: 257 entries -> 'A'(65)=len 1(0), 'B'(66)=len 2(10), len-3 match(256)=len 2(11).
	bw.writeBits(257, 9)
	for i := range 257 {
		switch i {
		case 'A':
			bw.writeBits(1, 5)
		case 'B', 256:
			bw.writeBits(2, 5)
		default:
			bw.writeBits(0, 5)
		}
	}
	// Pos tree: 14 entries -> code 1=len 1(0, dist=1), code 0=len 2(10), code 13=len 2(11, repeat).
	bw.writeBits(14, 5)
	for i := range 14 {
		switch i {
		case 1:
			bw.writeBits(1, 4)
		case 0, 13:
			bw.writeBits(2, 4)
		default:
			bw.writeBits(0, 4)
		}
	}
	bw.writeBits(0, 1) // 'A'
	bw.writeBits(2, 2) // 'B'
	bw.writeBits(3, 2) // match len 3
	bw.writeBits(0, 1) // dist code 1 -> dist 1
	bw.writeBits(3, 2) // match len 3
	bw.writeBits(3, 2) // dist code 13 -> repeat dist 1
	data := buildDMS(t, trkBanner, modeHeavy1, bw.bytes(), 8)
	data[hdrLen+flagsIdx] = 0x02

	got, err := dms.ReadBanners(bytes.NewReader(data))
	be.Err(t, err, nil)
	be.Equal(t, got, []string{"ABABABAB"})
}

type errReader struct{ err error }

func (e errReader) Read(_ []byte) (int, error) { return 0, e.err }

func TestReadHeaderIOError(t *testing.T) {
	t.Parallel()

	_, err := dms.ReadHeader(errReader{err: io.ErrClosedPipe})
	be.True(t, errors.Is(err, io.ErrClosedPipe))
	be.True(t, !errors.Is(err, dms.ErrInvalid))
}

func TestUnsupportedFloppyTrack(t *testing.T) {
	t.Parallel()

	data := buildDMS(t, 0, modeUnknown, []byte{1, 2, 3}, 10)
	_, err := dms.Read(bytes.NewReader(data))
	be.True(t, errors.Is(err, dms.ErrUnsupported))
}

func TestMetaTracksIsolatedInReadBanners(t *testing.T) {
	t.Parallel()

	var bw bitWriter
	bw.writeBits(0, 9)
	bw.writeBits('B', 9)
	bw.writeBits(0, 5)
	bw.writeBits(0, 5)
	data := buildDMS(t, trkBanner, modeHeavy1, bw.bytes(), 2)
	data[hdrLen+flagsIdx] = 0x03
	data = appendTrack(t, data, trkBanner, modeHeavy1, []byte{0x00}, 2)
	data[len(data)-1-trkHdrLen+flagsIdx] = 0x01

	_, err := dms.ReadBanners(bytes.NewReader(data))
	be.True(t, errors.Is(err, dms.ErrInvalid))
}

func TestReadCompressedModes(t *testing.T) {
	t.Parallel()

	t.Run("quick and medium literals", func(t *testing.T) {
		t.Parallel()

		var bw bitWriter
		for _, b := range []byte("HI") {
			bw.writeBits(1, 1)
			bw.writeBits(uint32(b), 8)
		}
		payload := bw.bytes()

		for _, m := range []byte{modeQuick, modeMedium} {
			data := buildDMS(t, trkBanner, m, payload, 2)
			got, err := dms.ReadBanners(bytes.NewReader(data))
			be.Err(t, err, nil)
			be.Equal(t, got, []string{"HI"})
		}
	})

	t.Run("heavy single-symbol tree", func(t *testing.T) {
		t.Parallel()

		var bw bitWriter
		bw.writeBits(0, 9)   // c_tree n=0 (single symbol)
		bw.writeBits('A', 9) // literal 'A'
		bw.writeBits(0, 5)   // pt_tree n=0 (single symbol)
		bw.writeBits(0, 5)   // position 0
		payload := bw.bytes()

		for _, m := range []byte{modeHeavy1, modeHeavy2} {
			data := buildDMS(t, trkBanner, m, payload, 3)
			data[hdrLen+flagsIdx] = 0x02
			got, err := dms.ReadBanners(bytes.NewReader(data))
			be.Err(t, err, nil)
			be.Equal(t, got, []string{"AAA"})
		}
	})
}

func TestModeString(t *testing.T) {
	t.Parallel()

	be.Equal(t, dms.Store.String(), "none")
	be.Equal(t, dms.RLE.String(), "simple")
	be.Equal(t, dms.Quick.String(), "quick")
	be.Equal(t, dms.Medium.String(), "medium")
	be.Equal(t, dms.Deep.String(), "deep")
	be.Equal(t, dms.Heavy1.String(), "heavy1")
	be.Equal(t, dms.Heavy2.String(), "heavy2")
	be.Equal(t, dms.Mode(99).String(), "unknown(99)")
}

func TestDiskTypeAndInfo(t *testing.T) {
	t.Parallel()

	be.Equal(t, dms.DiskOFS0.String(), "AmigaOS 1.0 OFS")
	be.Equal(t, dms.DiskOFS.String(), "AmigaOS 1.0 OFS")
	be.Equal(t, dms.DiskFFS.String(), "AmigaOS 2.0 FFS")
	be.Equal(t, dms.DiskOFSIntl.String(), "AmigaOS 3.0 OFS / International")
	be.Equal(t, dms.DiskFFSIntl.String(), "AmigaOS 3.0 FFS / International")
	be.Equal(t, dms.DiskOFSDC.String(), "AmigaOS 3.0 OFS / Dir Cache")
	be.Equal(t, dms.DiskFFSDC.String(), "AmigaOS 3.0 FFS / Dir Cache")
	be.Equal(t, dms.DiskFMS.String(), "FMS Amiga System File")
	be.Equal(t, dms.DiskType(99).String(), "unknown(99)")

	var hdr [hdrLen]byte
	copy(hdr[0:4], "DMS!")
	binary.BigEndian.PutUint16(hdr[0x08:0x0A], 0xFFFF) // must NOT bleed into Info
	binary.BigEndian.PutUint16(hdr[0x0A:0x0C], dms.InfoBanner|dms.InfoRegistered)
	binary.BigEndian.PutUint32(hdr[0x0C:0x10], 788918400) // 1995-01-01 00:00:00 UTC
	binary.BigEndian.PutUint32(hdr[0x18:0x1C], 901120)
	binary.BigEndian.PutUint16(hdr[0x28:0x2A], 9) // old wrong diskTypeOff must be ignored
	binary.BigEndian.PutUint16(hdr[0x32:0x34], uint16(dms.DiskFFS))

	got, err := dms.ReadHeader(bytes.NewReader(hdr[:]))
	be.Err(t, err, nil)
	be.Equal(t, got.Info, uint32(dms.InfoBanner|dms.InfoRegistered))
	be.Equal(t, got.Modified.Year(), 1995)
	be.Equal(t, got.DiskType, dms.DiskFFS)
	be.Equal(t, got.UnpackedSize, uint32(901120))
	be.Equal(t, got.DiskSize, uint32(901120))
}

func TestMultipleFileIDs(t *testing.T) {
	t.Parallel()

	first := buildDMS(t, trkFileID, modeStore, []byte("first diz"), len("first diz"))
	second := buildDMS(t, trkFileID, modeStore, []byte("second diz"), len("second diz"))
	// Append only the second track (skipping its 56-byte archive header).
	combined := append(append([]byte(nil), first...), second[hdrLen:]...)

	ids, err := dms.ReadFileIDs(bytes.NewReader(combined))
	be.Err(t, err, nil)
	be.Equal(t, ids, []string{"first diz", "second diz"})

	one, err := dms.ReadFileID(bytes.NewReader(combined))
	be.Err(t, err, nil)
	be.Equal(t, one, "first diz")

	img, err := dms.Read(bytes.NewReader(combined))
	be.Err(t, err, nil)
	be.Equal(t, img.FileID, "first diz")
	be.Equal(t, img.FileIDs, []string{"first diz", "second diz"})
}

func TestReadDiskTrack(t *testing.T) {
	t.Parallel()

	track0 := make([]byte, 11*512*2)
	copy(track0, []byte("DOS\x00"))
	data := buildDMS(t, 0, modeStore, track0, len(track0))

	img, err := dms.Read(bytes.NewReader(data))
	be.Err(t, err, nil)
	be.Equal(t, len(img.Data), 901120)
	be.Equal(t, img.Data[:4], []byte("DOS\x00"))
}

func TestHeavyMultiSymbolTree(t *testing.T) {
	t.Parallel()

	// Build a canonical heavy1 char tree with 13-bit overflow codes:
	// symbol 0..11 have lengths 1..12, symbol 12..13 have length 13.
	// Distance tree: code 0 (len 1 -> dist 0), code 2 (len 2 -> dist 2+extra), code 13 (len 2 -> repeat).
	var bw bitWriter
	bw.writeBits(14, 9) // char tree: 14 codes
	for i := range 12 {
		bw.writeBits(uint32(i+1), 5)
	}
	bw.writeBits(13, 5)
	bw.writeBits(13, 5)

	bw.writeBits(14, 5) // pos tree: 14 codes
	for i := range 14 {
		switch i {
		case 0:
			bw.writeBits(1, 4)
		case 2, 13:
			bw.writeBits(2, 4)
		default:
			bw.writeBits(0, 4)
		}
	}

	// Emit symbol 0 (0x00, 1 bit), symbol 12 (12 ones + 0), symbol 13 (12 ones + 1).
	bw.writeBits(0, 1)
	bw.writeBits(0x1FFE, 13)
	bw.writeBits(0x1FFF, 13)

	data := buildDMS(t, trkBanner, modeHeavy1, bw.bytes(), 3)
	data[hdrLen+flagsIdx] = 0x02

	got, err := dms.ReadBanners(bytes.NewReader(data))
	be.Err(t, err, nil)
	be.Equal(t, got, []string{"\x00\x0c\x0d"})
}

func TestTestdataFixtures(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"defacto2-ans.dms", "defacto2-rle.dms", "defacto2-txt.dms"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join("testdata", name)
			img, err := dms.Open(path)
			be.Err(t, err, nil)
			be.True(t, len(img.Banners) > 0)
			be.True(t, len(strings.TrimSpace(img.Banners[0])) > 0)
		})
	}

	t.Run("encrypted.dms", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join("testdata", "encrypted.dms")
		_, err := dms.Open(path)
		be.True(t, errors.Is(err, dms.ErrEncrypted))

		const want = "DOS\x00hello encrypted dms!"
		img, err := dms.OpenWithPassword(path, "test")
		be.Err(t, err, nil)
		be.Equal(t, string(img.Data[:len(want)]), want)
	})
}
