package explode

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestCorruptStream(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"empty", []byte{}, io.EOF},
		{"incomplete_header", []byte{0x05, 0x12}, io.EOF},
		{"bad_tree_len", []byte{0x00, 0x00}, ErrHeader},
		{"random_bytes", []byte{0x02, 0xFF, 0x00, 0xAA, 0x55}, ErrHeader},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newReader(bytes.NewReader(tc.data), 4096, 0)
			defer r.Close()

			buf := make([]byte, 1024)
			_, err := io.ReadFull(r, buf)
			if !errors.Is(err, tc.want) {
				t.Errorf("got error %v, want %v", err, tc.want)
			}
		})
	}
}
