package bincue

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	framesPerSecond = 75 // CD-ROM frames per second
	secondsPerMin   = 60 // seconds per minute
	msfParts        = 3  // minutes, seconds, frames
	fileFields      = 2  // FILE name and type
	trackFields     = 3  // TRACK number and mode
	indexFields     = 3  // INDEX number and MSF timestamp
)

// Index represents a track index point in a CUE sheet.
type Index struct {
	Number  int   // index number within the track
	Address int64 // zero-based sector address on the disc
}

// Track represents a single track entry in a CUE sheet.
type Track struct {
	Number  int     // track number on the disc
	Mode    Mode    // sector layout mode
	Indices []Index // index points within the track
}

// FileEntry groups the tracks belonging to one FILE directive in a CUE sheet.
type FileEntry struct {
	Name   string  // path or filename of the image
	Type   string  // file format type, such as BINARY
	Tracks []Track // tracks contained in this file
}

// Sheet represents a parsed CUE sheet.
type Sheet struct {
	Files []FileEntry // file entries listed in the cue sheet
}

// OpenCue opens and parses the named CUE sheet.
func OpenCue(name string) (*Sheet, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf(format, "open cue "+name, err)
	}
	defer f.Close()
	return ReadCue(f)
}

// ReadCue parses a CDRWIN CUE sheet from r.
func ReadCue(r io.Reader) (*Sheet, error) {
	sheet := &Sheet{Files: nil}
	scanner := bufio.NewScanner(r)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		err := lineCue(sheet, line)
		if err != nil {
			return nil, err
		}
	}

	err := scanner.Err()
	if err != nil {
		return nil, fmt.Errorf(format, "scan cue", err)
	}

	if len(sheet.Files) == 0 {
		return nil, ErrFormat
	}

	return sheet, nil
}

// lineCue parses a single FILE, TRACK, or INDEX line and appends it to sheet.
func lineCue(sheet *Sheet, line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}

	switch strings.ToUpper(fields[0]) {
	// Audio/CD-Text directives (PERFORMER, SONGWRITER, ISRC, PREGAP, POSTGAP,
	// FLAGS, CDTEXTFILE, etc.) are intentionally ignored: bincue targets data
	// disc images, whose metadata lives in the ISO 9660 PVD.
	case "FILE":
		fe, err := lineFile(line)
		if err != nil {
			return err
		}
		sheet.Files = append(sheet.Files, fe)
	case "TRACK":
		if len(sheet.Files) == 0 {
			return ErrFormat
		}

		tr, err := lineTrack(fields)
		if err != nil {
			return err
		}

		cur := &sheet.Files[len(sheet.Files)-1]
		cur.Tracks = append(cur.Tracks, tr)
	case "INDEX":
		if len(sheet.Files) == 0 {
			return ErrFormat
		}

		cur := &sheet.Files[len(sheet.Files)-1]
		if len(cur.Tracks) == 0 {
			return ErrFormat
		}

		idx, err := lineIndex(fields)
		if err != nil {
			return err
		}

		tr := &cur.Tracks[len(cur.Tracks)-1]
		tr.Indices = append(tr.Indices, idx)
	}

	return nil
}

// lineFile parses a FILE directive into a FileEntry.
func lineFile(line string) (FileEntry, error) {
	rest := strings.TrimSpace(line[len("FILE"):])
	var name, fileType string
	if strings.HasPrefix(rest, "\"") {
		end := strings.Index(rest[1:], "\"")
		if end < 0 {
			return FileEntry{}, ErrFormat
		}

		name = rest[1 : end+1]
		fileType = strings.TrimSpace(rest[end+2:])
		if fileType == "" {
			return FileEntry{}, ErrFormat
		}
		return FileEntry{Name: name, Type: strings.ToUpper(fileType), Tracks: nil}, nil
	}

	fields := strings.Fields(rest)
	if len(fields) < fileFields {
		return FileEntry{}, ErrFormat
	}
	name = fields[0]
	fileType = fields[1]
	return FileEntry{Name: name, Type: strings.ToUpper(fileType), Tracks: nil}, nil
}

// lineTrack parses a TRACK directive into a Track.
func lineTrack(fields []string) (Track, error) {
	if len(fields) < trackFields {
		return Track{}, ErrFormat
	}

	num, err := strconv.Atoi(fields[1])
	if err != nil {
		return Track{}, ErrFormat
	}

	mode := mode(fields[2])
	return Track{Number: num, Mode: mode, Indices: nil}, nil
}

// mode maps a CUE track mode string to its corresponding Mode value.
func mode(s string) Mode {
	switch strings.ToUpper(s) {
	case "MODE1/2352":
		return Raw1
	case "MODE2/2352":
		return Raw2
	case "MODE1/2048":
		return Cooked
	case "MODE2/2336":
		return Formless
	case "AUDIO":
		return Audio
	default:
		return Unknown
	}
}

// lineIndex parses an INDEX directive into an Index.
func lineIndex(fields []string) (Index, error) {
	if len(fields) < indexFields {
		return Index{}, ErrFormat
	}

	num, err := strconv.Atoi(fields[1])
	if err != nil {
		return Index{}, ErrFormat
	}

	address, err := msf(fields[2])
	if err != nil {
		return Index{}, err
	}

	return Index{Number: num, Address: address}, nil
}

// msf parses a minutes:seconds:frames timestamp into a zero-based sector address.
func msf(s string) (int64, error) {
	parts := strings.Split(s, ":")
	if len(parts) != msfParts {
		return 0, ErrFormat
	}

	mm, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, ErrFormat
	}

	ss, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, ErrFormat
	}

	ff, err := strconv.Atoi(parts[2])
	if err != nil {
		return 0, ErrFormat
	}

	if mm < 0 || ss < 0 || ss >= secondsPerMin || ff < 0 || ff >= framesPerSecond {
		return 0, ErrFormat
	}

	return int64((mm*secondsPerMin+ss)*framesPerSecond + ff), nil
}
