package lha_test

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/bengarrett/library/lha"
)

func FuzzNewReader(f *testing.F) {
	seed, err := os.ReadFile("testdata/LH5.LZH")
	if err == nil {
		f.Add(seed)
	}
	f.Add([]byte{0x00})

	f.Fuzz(func(_ *testing.T, data []byte) {
		r, err := lha.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return
		}
		for _, entry := range r.File {
			rc, err := entry.Open()
			if err != nil {
				continue
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(rc, 1<<20))
			_ = rc.Close()
		}
	})
}
