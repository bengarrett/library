package expand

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
		{"empty", []byte{}, io.ErrUnexpectedEOF},
		{"truncated", []byte{0x00, 0x00}, io.ErrUnexpectedEOF},
		{"invalid_follower_count", []byte{0x3F}, ErrData},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := dcomp(bytes.NewReader(tc.data), Expand5)
			defer r.Close()

			buf := make([]byte, 16)
			_, err := r.Read(buf)
			if !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}
