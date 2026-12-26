package cp2_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/bengarrett/library/disk/cp2"
	"github.com/nalgeon/be"
)

func buildCP2(t *testing.T, sectors [][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("SOFTWARE PIRATESRelease 4.02$0")

	// 1 track index block: 3-byte group header + 387-byte track entry = 390 bytes.
	const idxLen = 3 + 387
	idx := make([]byte, idxLen)
	binary.LittleEndian.PutUint16(idx[0:2], idxLen)
	if n := len(sectors); n > 0 && n <= 24 {
		idx[4] = byte(n)
	}

	const baseOff = 0x16AD
	for i := range sectors {
		if i > 23 {
			break
		}
		sOff := 6 + i*16
		idx[sOff+3] = 0           // cyl 0
		idx[sOff+4] = 0           // head 0
		idx[sOff+5] = byte(i + 1) // 1-based sector number
		idx[sOff+6] = 2           // 512 bytes
		dOff := baseOff + i*512
		binary.LittleEndian.PutUint16(idx[sOff+7:sOff+9], uint16(dOff))
	}
	buf.Write(idx)
	var dataHdr [4]byte
	if dl := len(sectors) * 512; dl > 0 && dl <= 0xFFFF {
		binary.LittleEndian.PutUint16(dataHdr[2:4], uint16(dl))
	}
	buf.Write(dataHdr[:])
	for _, s := range sectors {
		buf.Write(s)
	}
	return buf.Bytes()
}

func TestRead(t *testing.T) {
	t.Parallel()

	sec1 := bytes.Repeat([]byte{'A'}, 512)
	sec2 := bytes.Repeat([]byte{'B'}, 512)
	raw := buildCP2(t, [][]byte{sec1, sec2})

	img, err := cp2.Read(bytes.NewReader(raw))
	be.Err(t, err, nil)
	be.Equal(t, img.Version, "4.02")
	be.Equal(t, img.Cylinders, 1)
	be.Equal(t, img.Heads, 1)
	be.Equal(t, img.SectorsPerTrack, 2)
	be.Equal(t, len(img.Data), 1024)
	be.Equal(t, img.Data[:512], sec1)
	be.Equal(t, img.Data[512:], sec2)
}

func TestInvalid(t *testing.T) {
	t.Parallel()

	_, err := cp2.Read(bytes.NewReader([]byte("not a cp2 image")))
	be.True(t, errors.Is(err, cp2.ErrInvalid))
}
