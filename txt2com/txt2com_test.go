package txt2com_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/txt2com"
)

const (
	jumpPrefix = "\xe9\x38\x01"
	signature  = "TXT2COM Conversion utility. Vers 1.1\r\n"
	sigOff     = 3
	lenOff     = 0x679
	dataOff    = 0x67f
)

func buildCOM(payload []byte) []byte {
	out := make([]byte, dataOff+len(payload))
	copy(out, jumpPrefix)
	copy(out[sigOff:], signature)
	n := uint16(min(len(payload), math.MaxUint16))
	binary.LittleEndian.PutUint16(out[lenOff:lenOff+2], n)
	copy(out[dataOff:], payload)
	return out
}

func TestIsCOM(t *testing.T) {
	valid := buildCOM([]byte("hello"))
	badSig := bytes.Clone(valid)
	badSig[sigOff] = 'X'

	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"valid", valid, true},
		{"nil", nil, false},
		{"bad sig", badSig, false},
		{"zero payload", buildCOM(nil), false},
		{"truncated", valid[:len(valid)-1], false},
	}
	for _, tc := range tests {
		if got := txt2com.IsCOM(tc.data); got != tc.want {
			t.Fatalf("%s: IsCOM() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDecodePlainAndColors(t *testing.T) {
	got, err := txt2com.Decode(buildCOM([]byte("plain text\r\n")))
	if err != nil {
		t.Fatalf("Decode plain: %v", err)
	}
	if string(got) != "plain text\r\n" {
		t.Fatalf("got %q", string(got))
	}

	got, err = txt2com.Decode(buildCOM([]byte("~0EHi ~8C!~07 bye ~ZZ")))
	if err != nil {
		t.Fatalf("Decode raw: %v", err)
	}
	if string(got) != "~0EHi ~8C!~07 bye ~ZZ" {
		t.Fatalf("got %q", string(got))
	}

	got, err = txt2com.DecodeANSI(buildCOM([]byte("~0EHi ~8C!~07 bye ~ZZ")))
	if err != nil {
		t.Fatalf("DecodeANSI: %v", err)
	}
	want := "\x1b[0;1;33mHi \x1b[5;31m!\x1b[0m bye ~ZZ"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}
}

func TestOpenReadAndErrors(t *testing.T) {
	raw := buildCOM([]byte("~0FOK"))
	path := filepath.Join(t.TempDir(), "TEST.COM")
	err := os.WriteFile(path, raw, 0o600)
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := txt2com.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(got) != "~0FOK" {
		t.Fatalf("got %q", string(got))
	}

	_, err = txt2com.Read(bytes.NewReader(make([]byte, 65537)))
	if !errors.Is(err, txt2com.ErrFormat) {
		t.Fatalf("too large: got %v, want ErrFormat", err)
	}

	_, err = txt2com.Decode([]byte("not a com"))
	if !errors.Is(err, txt2com.ErrFormat) {
		t.Fatalf("bad format: got %v, want ErrFormat", err)
	}

	_, err = txt2com.Decode(raw[:len(raw)-1])
	if !errors.Is(err, txt2com.ErrTruncated) {
		t.Fatalf("truncated: got %v, want ErrTruncated", err)
	}
}
