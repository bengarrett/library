package lzx_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/bengarrett/library/lzx"
)

func FuzzNewReader(f *testing.F) {
	f.Add([]byte("LZX\x00\x00\x00\x00\x00\x00\x00"))
	f.Add(buildTestArchive(buildTestMember(testMember{
		name:     "a.txt",
		comment:  "",
		method:   lzx.MethodStore,
		data:     []byte("hi"),
		unpacked: 2,
		crc:      0,
		date:     0,
	})))

	f.Fuzz(func(_ *testing.T, data []byte) {
		r, err := lzx.NewReader(bytes.NewReader(data), int64(len(data)))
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
