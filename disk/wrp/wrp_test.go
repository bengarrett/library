package wrp_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/disk/wrp"
	"github.com/nalgeon/be"
)

func buildWRPChunk(track, side uint16, algo byte, payload []byte) []byte {
	var hdr [26]byte
	copy(hdr[0:10], "Warp v1.1\x00")
	binary.BigEndian.PutUint16(hdr[10:12], track)
	binary.BigEndian.PutUint16(hdr[12:14], side)
	hdr[19] = algo
	if n := len(payload); n >= 0 && n <= 0x7fffffff {
		binary.BigEndian.PutUint32(hdr[22:26], uint32(n))
	}
	return append(hdr[:], payload...)
}

func TestReadTracksAndBanner(t *testing.T) {
	t.Parallel()

	var stream bytes.Buffer
	// Embedded BBS banner (track 0xFFFF, stored)
	stream.Write(buildWRPChunk(0xFFFF, 0, 0, []byte("Amiga BBS Banner")))

	// Track 0, Side 0: stored bootblock ("DOS\x01")
	track0 := make([]byte, 11*512)
	copy(track0[0:4], []byte{'D', 'O', 'S', 1})
	stream.Write(buildWRPChunk(0, 0, 0, track0))

	// Track 1, Side 1: RLE-encoded 'A' x 10
	rlePayload := []byte{'A', 0x90, 10}
	stream.Write(buildWRPChunk(1, 1, 3, rlePayload))

	img, err := wrp.Read(&stream)
	be.Err(t, err, nil)
	be.Equal(t, img.Banner, "Amiga BBS Banner")
	be.Equal(t, img.Banners, []string{"Amiga BBS Banner"})
	be.Equal(t, len(img.Data), 80*2*11*512)
	be.Equal(t, img.Data[0:4], []byte{'D', 'O', 'S', 1})

	off := (1*2 + 1) * 11 * 512
	be.Equal(t, img.Data[off:off+10], bytes.Repeat([]byte{'A'}, 10))
}

func TestInvalidArchive(t *testing.T) {
	t.Parallel()

	_, err := wrp.Read(bytes.NewReader([]byte("not a warp file")))
	be.True(t, errors.Is(err, wrp.ErrInvalid))

	_, err = wrp.Open(filepath.Join(t.TempDir(), "missing.wrp"))
	be.True(t, err != nil)
}

func TestModesAndSides(t *testing.T) {
	t.Parallel()

	// Side "TOP" and "BOT" headers with stored mode.
	var stream bytes.Buffer
	var hdr [26]byte
	copy(hdr[0:10], "Warp v1.1\x00")
	binary.BigEndian.PutUint16(hdr[10:12], 2)
	copy(hdr[12:15], "TOP")
	hdr[19] = 0
	binary.BigEndian.PutUint32(hdr[22:26], 4)
	stream.Write(hdr[:])
	stream.WriteString("TOP!")

	copy(hdr[12:15], "BOT")
	stream.Write(hdr[:])
	stream.WriteString("BOT!")

	// Mode 2 (Huffman): 1 node where bit 0 -> 'Z', bit 1 -> EOF (256).
	var huf bytes.Buffer
	_ = binary.Write(&huf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&huf, binary.LittleEndian, uint16(0xFFFF-'Z'))
	_ = binary.Write(&huf, binary.LittleEndian, uint16(0xFFFF-256))
	huf.WriteByte(0b10) // bit 0 = 'Z', bit 1 = EOF
	stream.Write(buildWRPChunk(3, 0, 2, huf.Bytes()))

	// Mode 1 (LZW): maxBits=12, followed by 9-bit LSB codes for 'A', 'B'.
	lzw := []byte{12, 0x41, 0x84, 0x00}
	stream.Write(buildWRPChunk(4, 0, 1, lzw))

	img, err := wrp.Read(&stream)
	be.Err(t, err, nil)

	topOff := (2 * 2) * 11 * 512
	botOff := (2*2 + 1) * 11 * 512
	hufOff := (3 * 2) * 11 * 512
	lzwOff := (4 * 2) * 11 * 512
	be.Equal(t, string(img.Data[topOff:topOff+4]), "TOP!")
	be.Equal(t, string(img.Data[botOff:botOff+4]), "BOT!")
	be.Equal(t, img.Data[hufOff], byte('Z'))
	be.Equal(t, string(img.Data[lzwOff:lzwOff+2]), "AB")
}

func TestUnsupportedMFM(t *testing.T) {
	t.Parallel()

	var hdr [26]byte
	copy(hdr[0:10], "Warp v1.1\x00")
	hdr[17] = 2
	hdr[19] = 4 // > algoRLE

	_, err := wrp.Read(bytes.NewReader(hdr[:]))
	be.True(t, errors.Is(err, wrp.ErrUnsupported))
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

func TestReadBanners(t *testing.T) {
	t.Parallel()

	t.Run("multiple interleaved", func(t *testing.T) {
		t.Parallel()

		var stream bytes.Buffer
		stream.Write(buildWRPChunk(0xFFFF, 0, 0, []byte("first")))
		stream.Write(buildWRPChunk(0, 0, 0, bytes.Repeat([]byte{'X'}, 11*512)))
		stream.Write(buildWRPChunk(0xFFFF, 0, 0, []byte("second")))

		got, err := wrp.ReadBanners(bytes.NewReader(stream.Bytes()))
		be.Err(t, err, nil)
		be.Equal(t, got, []string{"first", "second"})

		img, err := wrp.Read(bytes.NewReader(stream.Bytes()))
		be.Err(t, err, nil)
		be.Equal(t, img.Banner, "first")
		be.Equal(t, img.Banners, []string{"first", "second"})
	})

	t.Run("skip on non-seeker", func(t *testing.T) {
		t.Parallel()

		var stream bytes.Buffer
		stream.Write(buildWRPChunk(0, 0, 0, bytes.Repeat([]byte{'X'}, 11*512)))
		stream.Write(buildWRPChunk(0xFFFF, 0, 0, []byte("after")))

		got, err := wrp.ReadBanners(nonSeeker{r: bytes.NewReader(stream.Bytes())})
		be.Err(t, err, nil)
		be.Equal(t, got, []string{"after"})
	})

	t.Run("stops at copy-protected track and returns banners", func(t *testing.T) {
		t.Parallel()

		protected := buildWRPChunk(0, 0, 4, []byte("raw-mfm-data"))
		protected[17] = 2

		var stream bytes.Buffer
		stream.Write(buildWRPChunk(0xFFFF, 0, 0, []byte("before protected")))
		stream.Write(protected)

		got, err := wrp.ReadBanners(bytes.NewReader(stream.Bytes()))
		be.Err(t, err, nil)
		be.Equal(t, got, []string{"before protected"})
	})

	t.Run("invalid", func(t *testing.T) {
		t.Parallel()

		_, err := wrp.ReadBanners(bytes.NewReader([]byte("not a warp file")))
		be.True(t, errors.Is(err, wrp.ErrInvalid))
	})
}
