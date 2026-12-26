package dostime_test

import (
	"fmt"

	"github.com/bengarrett/library/dostime"
)

func ExampleAmiga() {
	// 1995-07-04 12:30:00 in Amiga days since 1978-01-01, minutes, and ticks.
	fmt.Println(dostime.Amiga(6393, 12*60+30, 0).Format("2006-01-02 15:04:05"))
	// Output: 1995-07-04 12:30:00
}

func ExampleCPM() {
	// 1995-07-04 12:30:00 in CP/M days since 1978-01-01 (1-based) and packed MS-DOS time.
	clock := uint16((12 << 11) | (30 << 5))
	fmt.Println(dostime.CPM(6394, clock).Format("2006-01-02 15:04:05"))
	// Output: 1995-07-04 12:30:00
}

func ExampleUTC() {
	// 1995-07-04 12:30:00 in packed MS-DOS date/time format.
	date := uint16((15 << 9) | (7 << 5) | 4)
	clock := uint16((12 << 11) | (30 << 5))
	fmt.Println(dostime.UTC(date, clock).Format("2006-01-02 15:04:05"))
	// Output: 1995-07-04 12:30:00
}
