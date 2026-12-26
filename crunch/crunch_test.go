package crunch_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/crunch"
	"github.com/nalgeon/be"
)

func TestNewReader(t *testing.T) {
	t.Parallel()

	f, err := os.Open(filepath.Join("..", "testdata", "TESTDAT2.TZT"))
	be.Err(t, err, nil)
	defer f.Close()

	r, err := crunch.NewReader(f)
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, r.Name, "TESTDAT2.TXT")
	be.Equal(t, r.Revision, byte(0x24))
	be.Equal(t, r.Checksum, uint16(0xAF8C))

	got, err := io.ReadAll(r)
	be.Err(t, err, nil)

	want, err := os.ReadFile(filepath.Join("..", "testdata", "TESTDAT2.TXT"))
	be.Err(t, err, nil)
	be.Equal(t, got, want)
}

func TestErrors(t *testing.T) {
	t.Parallel()

	_, err := crunch.NewReader(bytes.NewReader([]byte{0x00, 0x00}))
	be.Err(t, err, crunch.ErrFormat)

	// Crunch revision 0x30 is unsupported.
	v3 := []byte{0x76, 0xFE, 'A', 0x00, 0x30, 0x30, 0x00, 0x00}
	_, err = crunch.NewReader(bytes.NewReader(v3))
	be.Err(t, err, crunch.ErrUnsupported)

	// Corrupt the trailing checksum of TESTDAT2.TZT.
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "TESTDAT2.TZT"))
	be.Err(t, err, nil)
	raw[len(raw)-1] ^= 0xFF
	_, err = crunch.NewReader(bytes.NewReader(raw))
	be.Err(t, err, crunch.ErrChecksum)
}

func TestResetAndNoChecksum(t *testing.T) {
	t.Parallel()

	// Encode 9-bit MSB-first codes: 'A', 'B', 0x101 (reset), 'C', 0x100 (EOF)
	// with errType=1 (no trailing checksum).
	codes := []uint16{'A', 'B', 0x101, 'C', 0x100}
	var payload bytes.Buffer
	var cur byte
	var cnt uint
	for _, c := range codes {
		for i := 8; i >= 0; i-- {
			cur = (cur << 1) | byte((c>>uint(i))&1)
			cnt++
			if cnt == 8 {
				payload.WriteByte(cur)
				cur = 0
				cnt = 0
			}
		}
	}
	if cnt > 0 {
		payload.WriteByte(cur << (8 - cnt))
	}

	var buf bytes.Buffer
	buf.Write([]byte{0x76, 0xFE})
	buf.WriteString("RESET.TXT")
	buf.WriteByte(0)
	buf.Write([]byte{0x24, 0x20, 0x01, 0x00})
	buf.Write(payload.Bytes())

	r, err := crunch.NewReader(&buf)
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, r.Name, "RESET.TXT")
	be.Equal(t, r.Checksum, uint16(0))

	got, err := io.ReadAll(r)
	be.Err(t, err, nil)
	be.Equal(t, string(got), "ABC")
}

func v1SlotFor(target byte) uint16 {
	var used [4096]bool
	used[0] = true
	for i := range 256 {
		local := (uint32(0xFFFF+uint16(i)) | 0x0800) & 0xFFFF
		local *= local
		idx := uint16((local >> 6) & 0x0FFF)
		if used[idx] {
			idx = (idx + 101) & 0x0FFF
			for used[idx] {
				idx = (idx + 1) & 0x0FFF
			}
		}
		used[idx] = true
		if byte(i) == target {
			return idx
		}
	}
	return 0
}

func TestV1(t *testing.T) {
	t.Parallel()

	slotA := v1SlotFor('A')

	var buf bytes.Buffer
	buf.Write([]byte{0x76, 0xFE})
	buf.WriteString("V1.TXT")
	buf.WriteByte(0)
	buf.Write([]byte{0x12, 0x10, 0x00, 0x00})

	// Two 12-bit MSB-first codes: slotA, 0 (EOF), followed by checksum for "A".
	buf.WriteByte(byte((slotA >> 4) & 0xFF))
	buf.WriteByte(byte((slotA & 0x0F) << 4))
	buf.WriteByte(0x00)
	buf.Write([]byte{byte('A'), 0x00})

	r, err := crunch.NewReader(&buf)
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, r.Name, "V1.TXT")
	be.Equal(t, r.Checksum, uint16('A'))

	got, err := io.ReadAll(r)
	be.Err(t, err, nil)
	be.Equal(t, string(got), "A")
}

func buildV2FullDictPayload(totalCodes int) (payload, want []byte) { //nolint:nonamedreturns
	var pbuf, wbuf bytes.Buffer
	var cur byte
	var cnt uint
	writeCode := func(code uint16, bits uint) {
		for i := int(bits) - 1; i >= 0; i-- {
			cur = (cur << 1) | byte((code>>uint(i))&1)
			cnt++
			if cnt == 8 {
				pbuf.WriteByte(cur)
				cur = 0
				cnt = 0
			}
		}
	}

	entry := uint16(260)
	codeSize := uint(9)
	trgMask := uint16(511)
	entFlag := true
	emit := func(b byte) {
		writeCode(uint16(b), codeSize)
		if entFlag {
			entFlag = false
			return
		}
		if entry < 4096 {
			entry++
			if entry >= trgMask && codeSize < 12 {
				codeSize++
				trgMask = (trgMask << 1) | 1
			}
		}
	}

	for i := range totalCodes {
		b := byte(i % 256)
		wbuf.WriteByte(b)
		emit(b)
		if b == 0x90 {
			emit(0x00)
		}
	}
	writeCode(0x100, codeSize)
	if cnt > 0 {
		pbuf.WriteByte(cur << (8 - cnt))
	}
	return pbuf.Bytes(), wbuf.Bytes()
}

func TestV2FullDict(t *testing.T) {
	t.Parallel()

	// Emit enough literal codes to fill the 4096-entry v2 dictionary and
	// trigger entry replacement (entfil), using errType=1 (no checksum).
	payload, want := buildV2FullDictPayload(3900)

	var buf bytes.Buffer
	buf.Write([]byte{0x76, 0xFE})
	buf.WriteString("FULL.TXT")
	buf.WriteByte(0)
	buf.Write([]byte{0x23, 0x20, 0x01, 0x00})
	buf.Write(payload)

	r, err := crunch.NewReader(&buf)
	be.Err(t, err, nil)
	defer r.Close()

	be.Equal(t, r.Name, "FULL.TXT")

	got, err := io.ReadAll(r)
	be.Err(t, err, nil)
	be.Equal(t, got, want)
}
