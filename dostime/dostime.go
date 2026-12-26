// Package dostime decodes packed date and time values.
//
//nolint:nonamedreturns
package dostime

import "time"

const (
	yearBase   = 1980
	yearShift  = 9
	yearMask   = 0x7f
	monthShift = 5
	monthMask  = 0x0f
	dayMask    = 0x1f

	hourShift = 11
	hourMask  = 0x1f
	minShift  = 5
	minMask   = 0x3f
	secMask   = 0x1f
	secStep   = 2

	amigaEpochYear = 1978
	amigaTicksSec  = 50
	hoursPerDay    = 24
)

// Local decodes packed MS-DOS date and clock values into a local [time.Time].
// It returns the zero time if the month or day is out of range.
func Local(date, clock uint16) time.Time {
	year, month, day := dateParts(date)
	if month < time.January || month > time.December || day < 1 || day > 31 {
		return time.Time{}
	}
	hour, minute, second := clockParts(clock)
	return time.Date(year, month, day, hour, minute, second, 0, time.Local)
}

// UTC decodes packed MS-DOS date and clock values into a UTC [time.Time].
// It returns the zero time if the month or day is out of range.
func UTC(date, clock uint16) time.Time {
	year, month, day := dateParts(date)
	if month < time.January || month > time.December || day < 1 || day > 31 {
		return time.Time{}
	}
	hour, minute, second := clockParts(clock)
	return time.Date(year, month, day, hour, minute, second, 0, time.UTC)
}

// CPM decodes a LUDEF5 CP/M epoch date and packed clock into a local [time.Time].
// The date is the number of days since Dec 31, 1977; zero returns the zero time.
func CPM(date, clock uint16) time.Time {
	if date == 0 {
		return time.Time{}
	}

	// Day 1 is January 1, 1978.
	base := time.Date(1977, time.December, 31, 0, 0, 0, 0, time.Local)
	d := base.AddDate(0, 0, int(date))
	hour, minute, second := clockParts(clock)

	return time.Date(d.Year(), d.Month(), d.Day(), hour, minute, second, 0, time.Local)
}

// Amiga decodes an AmigaDOS date stamp into a UTC [time.Time].
// days is days since Jan 1, 1978, mins is minutes past midnight, and ticks is 50Hz ticks.
func Amiga(days, mins, ticks uint32) time.Time {
	if days == 0 && mins == 0 && ticks == 0 {
		return time.Time{}
	}
	epoch := time.Date(amigaEpochYear, time.January, 1, 0, 0, 0, 0, time.UTC)
	return epoch.Add(
		time.Duration(days)*hoursPerDay*time.Hour +
			time.Duration(mins)*time.Minute +
			time.Duration(ticks/amigaTicksSec)*time.Second,
	)
}

func dateParts(date uint16) (year int, month time.Month, day int) {
	year = yearBase + int((date>>yearShift)&yearMask)
	month = time.Month((date >> monthShift) & monthMask)
	day = int(date & dayMask)
	return year, month, day
}

func clockParts(clock uint16) (hour, minute, second int) {
	hour = int((clock >> hourShift) & hourMask)
	minute = int((clock >> minShift) & minMask)
	second = int((clock & secMask) * secStep)
	return hour, minute, second
}
