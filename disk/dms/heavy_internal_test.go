package dms

import "testing"

func TestCodeStartsOversubscribedWraparound(t *testing.T) {
	t.Parallel()

	// Four symbols of length 1 have weight 4 * 32768 = 131072, which wraps uint16 to 0.
	_, ok := codeStarts([]byte{1, 1, 1, 1}, 4)
	if ok {
		t.Fatal("expected oversubscribed tree to be rejected")
	}
}
