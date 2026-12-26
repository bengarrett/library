package td0_test

import (
	"os"
	"testing"

	"github.com/bengarrett/library/disk/td0"
)

func FuzzDecode(f *testing.F) {
	seed, err := os.ReadFile("testdata/TEST.TD0")
	if err == nil {
		f.Add(seed)
	}
	f.Add([]byte("TD"))
	f.Add([]byte("td"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = td0.Decode(data)
	})
}
