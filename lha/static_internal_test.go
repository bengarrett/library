package lha

import (
	"errors"
	"testing"

	"github.com/bengarrett/library/internal/lzh"
)

func TestHuffmanOversubscribedWraparound(t *testing.T) {
	t.Parallel()

	// Four symbols of length 1 have weight 4 * 32768 = 131072, which wraps uint16 to 0.
	tbl := lzh.NewTable(codeSymbols, posLookup)
	err := mapErr(tbl.Build(4, []byte{1, 1, 1, 1}))
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v, want ErrCorrupt", err)
	}
}
