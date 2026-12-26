package dostime_test

import (
	"testing"
	"time"

	"github.com/bengarrett/library/dostime"
	"github.com/nalgeon/be"
)

func TestParse(t *testing.T) {
	t.Parallel()

	// 1995-03-15 14:30:20 (seconds are stored halved).
	dateVal := uint16((1995-1980)<<9 | 3<<5 | 15)
	timeVal := uint16(14<<11 | 30<<5 | 10)
	want := time.Date(1995, time.March, 15, 14, 30, 20, 0, time.Local)
	be.Equal(t, dostime.Local(dateVal, timeVal), want)

	// Invalid month or day returns zero time.
	be.Equal(t, dostime.Local(0, 0), time.Time{})
	badMonth := uint16(13 << 5)
	be.Equal(t, dostime.Local(badMonth|1, 0), time.Time{})
}

func TestParseUTC(t *testing.T) {
	t.Parallel()

	dateVal := uint16((1995-1980)<<9 | 3<<5 | 15)
	timeVal := uint16(14<<11 | 30<<5 | 10)
	want := time.Date(1995, time.March, 15, 14, 30, 20, 0, time.UTC)
	be.Equal(t, dostime.UTC(dateVal, timeVal), want)
	be.Equal(t, dostime.UTC(0, 0), time.Time{})
}
