package thedraw_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bengarrett/library/thedraw"
)

const (
	rleStubLen   = 0xf0
	rawStubLen   = 0xb0
	rowsOff      = 4
	payloadOff   = 4
	colsOff      = 5
	startOff     = 7
	sigOff       = 9
	leaOff       = 0x79
	wordBytes    = 2
	signature    = "TheDraw COM file Screen Save\x1a"
	rawLEA       = "\x8d\x36\xb0\x01"
	jumpOverStub = "\xeb\x3d\x90"
)

func buildRLE(t *testing.T, payload []byte) []byte {
	t.Helper()
	n := len(payload)
	if n > math.MaxUint16 {
		t.Fatalf("payload too large: %d", n)
	}
	out := make([]byte, rleStubLen+n)
	copy(out, jumpOverStub)
	binary.LittleEndian.PutUint16(out[payloadOff:payloadOff+wordBytes], uint16(min(n, math.MaxUint16)))
	copy(out[sigOff:], signature)
	copy(out[rleStubLen:], payload)
	return out
}

func buildRaw(rows byte, cols uint16, cells []byte) []byte {
	out := make([]byte, rawStubLen+len(cells))
	copy(out, jumpOverStub)
	out[rowsOff] = rows
	binary.LittleEndian.PutUint16(out[colsOff:colsOff+wordBytes], cols)
	copy(out[sigOff:], signature)
	copy(out[leaOff:], rawLEA)
	copy(out[rawStubLen:], cells)
	return out
}

func TestIsCOM(t *testing.T) {
	rle := buildRLE(t, []byte{0x0f, 'H', 'i', 0x18})
	badJump := bytes.Clone(rle)
	badJump[0] = 0x00
	badSig := bytes.Clone(rle)
	badSig[9] = 'X'
	truncated := rle[:len(rle)-1]

	const row = 80 * 2
	rows2 := make([]byte, 2*row)
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"valid rle", rle, true},
		{"valid raw", buildRaw(2, 80, rows2), true},
		{"nil", nil, false},
		{"text", []byte("Hello world\r\n"), false},
		{"truncated rle", truncated, false},
		{"wrong jump", badJump, false},
		{"wrong signature", badSig, false},
		{"zero payload", buildRLE(t, nil), false},
		{"raw zero rows", buildRaw(0, 80, rows2), false},
		{"raw too many columns", buildRaw(1, 161, make([]byte, 161*2)), false},
		{"raw truncated", buildRaw(2, 80, rows2[:row]), false},
	}
	for _, tc := range tests {
		if got := thedraw.IsCOM(tc.data); got != tc.want {
			t.Fatalf("%s: IsCOM() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDecodeRLE(t *testing.T) {
	payload := []byte{
		0x0b, 'H', 'I',
		0x14, 0x1a, 0x02, 'X',
		0x18,
		0x1b, 0x19, 0x03, '!',
		0x18,
		0x1b, 0x10, 0x19, 0x4f,
	}
	got, err := thedraw.Decode(buildRLE(t, payload))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := "\x1b[0;1;36mHI\x1b[41mXXX\x1b[0m\r\n" +
		"\x1b[1;5;36;41m    !\x1b[0m"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}
}

func TestDecodeFullRow(t *testing.T) {
	payload := []byte{0x0f, 0x1a, 0x4f, '#', 0x18, 'R', 'O', 'W', '2'}
	got, err := thedraw.Decode(buildRLE(t, payload))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := "\x1b[0;1m" + strings.Repeat("#", 80) + "ROW2\x1b[0m"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}
}

func TestDecodeRawAndSanitize(t *testing.T) {
	const (
		rows       = 2
		cols       = 80
		attrWhite  = 0x0f
		attrCyan   = 0x0b
		attrBlueBG = 0x1f
	)
	cells := make([]byte, 0, rows*cols*2)
	for range rows * cols {
		cells = append(cells, ' ', attrWhite)
	}
	copy(cells, []byte{'S', attrCyan, 'U', attrCyan})
	copy(cells[cols*2:], []byte{'R', attrBlueBG, 'G', attrBlueBG})

	got, err := thedraw.Decode(buildRaw(rows, cols, cells))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := "\x1b[0;1;36mSU\r\n\x1b[37;44mRG\x1b[0m"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}

	ctrlChars := [6]byte{0x00, '\r', '\n', 0x1a, 0x1b, 'A'}
	ctrlCells := make([]byte, 0, len(ctrlChars)*2)
	for _, ch := range ctrlChars {
		ctrlCells = append(ctrlCells, ch, 0x07)
	}
	gotCtrl, err := thedraw.Decode(buildRaw(1, 6, ctrlCells))
	if err != nil {
		t.Fatalf("Decode sanitize: %v", err)
	}
	if string(gotCtrl) != "\x1b[0m     A" {
		t.Fatalf("got %q, want %q", string(gotCtrl), "\x1b[0m     A")
	}
}

func TestOpenReadAndErrors(t *testing.T) {
	raw := buildRLE(t, []byte{0x0e, 'O', 'K'})
	path := filepath.Join(t.TempDir(), "TEST.COM")
	err := os.WriteFile(path, raw, 0o600)
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := thedraw.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(got) != "\x1b[0;1;33mOK\x1b[0m" {
		t.Fatalf("got %q", string(got))
	}

	_, err = thedraw.Read(bytes.NewReader(make([]byte, 65537)))
	if !errors.Is(err, thedraw.ErrFormat) {
		t.Fatalf("too large: got %v, want ErrFormat", err)
	}

	_, err = thedraw.Decode([]byte("Hello world"))
	if !errors.Is(err, thedraw.ErrFormat) {
		t.Fatalf("bad format: got %v, want ErrFormat", err)
	}

	truncated := raw[:len(raw)-1]
	_, err = thedraw.Decode(truncated)
	if !errors.Is(err, thedraw.ErrTruncated) {
		t.Fatalf("truncated: got %v, want ErrTruncated", err)
	}

	_, err = thedraw.Open(filepath.Join(t.TempDir(), "MISSING.COM"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: got %v, want ErrNotExist", err)
	}
}
