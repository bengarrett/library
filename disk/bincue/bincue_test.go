package bincue_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/bengarrett/library/disk/bincue"
	"github.com/nalgeon/be"
)

func buildRawImage(modeByte byte, dataOffset int, sectors [][]byte) []byte {
	sync := []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00}
	out := make([]byte, len(sectors)*2352)
	for i, data := range sectors {
		base := i * 2352
		copy(out[base:], sync)
		out[base+15] = modeByte
		copy(out[base+dataOffset:], data)
	}
	return out
}

func TestMode1Raw(t *testing.T) {
	t.Parallel()

	s0 := bytes.Repeat([]byte{'A'}, 2048)
	s1 := bytes.Repeat([]byte{'B'}, 2048)
	raw := buildRawImage(1, 16, [][]byte{s0, s1})

	r, err := bincue.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)
	be.Equal(t, r.Mode(), bincue.Raw1)
	be.Equal(t, r.Size(), int64(4096))

	// Cross-sector read spanning the end of sector 0 and start of sector 1.
	buf := make([]byte, 8)
	n, err := r.ReadAt(buf, 2044)
	be.Err(t, err, nil)
	be.Equal(t, n, 8)
	be.Equal(t, string(buf), "AAAABBBB")
}

func TestMode2Raw(t *testing.T) {
	t.Parallel()

	s0 := bytes.Repeat([]byte{'X'}, 2048)
	raw := buildRawImage(2, 24, [][]byte{s0})

	r, err := bincue.NewReader(bytes.NewReader(raw), int64(len(raw)))
	be.Err(t, err, nil)
	be.Equal(t, r.Mode(), bincue.Raw2)

	buf := make([]byte, 4)
	n, err := r.ReadAt(buf, 0)
	be.Err(t, err, nil)
	be.Equal(t, n, 4)
	be.Equal(t, string(buf), "XXXX")
}

func TestMode1Cooked(t *testing.T) {
	t.Parallel()

	iso := make([]byte, 17*2048)
	copy(iso[16*2048+1:], "CD001")
	copy(iso[0:], "HELLO")

	r, err := bincue.NewReader(bytes.NewReader(iso), int64(len(iso)))
	be.Err(t, err, nil)
	be.Equal(t, r.Mode(), bincue.Cooked)
	be.Equal(t, r.Size(), int64(len(iso)))

	buf := make([]byte, 5)
	n, err := r.ReadAt(buf, 0)
	be.Err(t, err, nil)
	be.Equal(t, n, 5)
	be.Equal(t, string(buf), "HELLO")
}

func TestParseCue(t *testing.T) {
	t.Parallel()

	cue := `
FILE "GAME DISC.BIN" BINARY
  TRACK 01 MODE1/2352
    INDEX 01 00:00:00
  TRACK 02 AUDIO
    INDEX 00 02:00:00
    INDEX 01 02:02:00
`
	sheet, err := bincue.ReadCue(strings.NewReader(cue))
	be.Err(t, err, nil)
	be.Equal(t, len(sheet.Files), 1)
	be.Equal(t, sheet.Files[0].Name, "GAME DISC.BIN")
	be.Equal(t, sheet.Files[0].Type, "BINARY")
	be.Equal(t, len(sheet.Files[0].Tracks), 2)
	be.Equal(t, sheet.Files[0].Tracks[0].Mode, bincue.Raw1)
	be.Equal(t, sheet.Files[0].Tracks[1].Mode, bincue.Audio)
	be.Equal(t, sheet.Files[0].Tracks[1].Indices[1].Address, int64(9150))
}

func TestErrors(t *testing.T) {
	t.Parallel()

	t.Run("too small", func(t *testing.T) {
		t.Parallel()
		_, err := bincue.NewReader(bytes.NewReader([]byte("short")), 5)
		be.Equal(t, errors.Is(err, bincue.ErrFormat), true)
	})

	t.Run("unsupported mode", func(t *testing.T) {
		t.Parallel()
		_, err := bincue.NewReaderMode(bytes.NewReader(make([]byte, 2352)), 2352, bincue.Audio)
		be.Equal(t, errors.Is(err, bincue.ErrMode), true)
	})

	t.Run("eof read", func(t *testing.T) {
		t.Parallel()
		raw := buildRawImage(1, 16, [][]byte{make([]byte, 2048)})
		r, err := bincue.NewReader(bytes.NewReader(raw), int64(len(raw)))
		be.Err(t, err, nil)
		_, err = r.ReadAt(make([]byte, 4), 2048)
		be.Equal(t, errors.Is(err, io.EOF), true)
	})

	t.Run("empty cue", func(t *testing.T) {
		t.Parallel()
		_, err := bincue.ReadCue(strings.NewReader(""))
		be.Equal(t, errors.Is(err, bincue.ErrFormat), true)
	})

	t.Run("missing file type", func(t *testing.T) {
		t.Parallel()
		_, err := bincue.ReadCue(strings.NewReader("FILE \"DISC.BIN\"\n"))
		be.Equal(t, errors.Is(err, bincue.ErrFormat), true)
	})

	t.Run("out of range msf", func(t *testing.T) {
		t.Parallel()
		cue := "FILE \"DISC.BIN\" BINARY\n  TRACK 01 MODE1/2352\n    INDEX 01 00:99:00\n"
		_, err := bincue.ReadCue(strings.NewReader(cue))
		be.Equal(t, errors.Is(err, bincue.ErrFormat), true)
	})
}

func TestOpenFixture(t *testing.T) {
	t.Parallel()

	sheet, err := bincue.OpenCue("../../testdata/TEST.CUE")
	be.Err(t, err, nil)
	be.Equal(t, len(sheet.Files), 1)
	be.Equal(t, sheet.Files[0].Name, "TEST.BIN")
	be.Equal(t, sheet.Files[0].Tracks[0].Mode, bincue.Raw1)

	rc, err := bincue.OpenReader("../../testdata/TEST.BIN")
	be.Err(t, err, nil)
	defer rc.Close()

	be.Equal(t, rc.Mode(), bincue.Raw1)
	be.Equal(t, rc.Size(), int64(35*2048))

	// Primary Volume Descriptor sits at logical sector 16 (byte offset 32768).
	pvd := make([]byte, 2048)
	n, err := rc.ReadAt(pvd, 16*2048)
	be.Err(t, err, nil)
	be.Equal(t, n, 2048)
	be.Equal(t, string(pvd[1:6]), "CD001")
	be.Equal(t, strings.TrimSpace(string(pvd[40:72])), "TESTDISC")
}
