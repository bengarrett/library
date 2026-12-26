package rle90_test

import (
	"testing"

	"github.com/bengarrett/library/rle90"
	"github.com/nalgeon/be"
)

func TestDecode(t *testing.T) {
	t.Parallel()

	be.Equal(t, rle90.Decode(nil), []byte{})
	be.Equal(t, rle90.Decode([]byte("ABC")), []byte("ABC"))
	be.Equal(t, rle90.Decode([]byte{'A', 0x90, 4, 'B'}), []byte("AAAAB"))
	be.Equal(t, rle90.Decode([]byte{'A', 0x90, 0x00, 'B'}), []byte{'A', 0x90, 'B'})
	be.Equal(t, rle90.Decode([]byte{'A', 0x90, 0x00, 0x90, 3}), []byte{'A', 0x90, 0x90, 0x90})
	be.Equal(t, rle90.Decode([]byte{'A', 0x90}), []byte("A"))
}
