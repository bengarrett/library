package arc_test

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/bengarrett/library/arc"
)

func FuzzNewReader(f *testing.F) {
	seed, err := os.ReadFile("testdata/ARC601.ARC")
	if err == nil {
		f.Add(seed)
	}
	f.Add([]byte{0x1a, 0x00})

	f.Fuzz(func(_ *testing.T, data []byte) {
		r, err := arc.NewReader(bytes.NewReader(data), int64(len(data)))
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
