// Package txt2com decodes Keith P. Graham's TXT2COM v1.1 self-displaying
// DOS .COM text files back to their embedded CP437 text.
//
// Format reference:
//   - [Archive Team]
//
// [Archive Team]: https://fileformats.archiveteam.org/wiki/TXT2COM_(Keith_P._Graham)
package txt2com

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
)

var (
	ErrFormat    = errors.New("txt2com: invalid screen save")
	ErrTruncated = errors.New("txt2com: truncated data")
)

const (
	// TXT2COM v1.1 header and payload layout.
	jumpPrefix = "\xe9\x38\x01"
	signature  = "TXT2COM Conversion utility. Vers 1.1\r\n"
	sigOff     = 3
	lenOff     = 0x679 // MOV CX, [0779h] in save routine
	dataOff    = 0x67f // LEA DX, [077Fh] in save routine
	wordBytes  = 2
	maxBytes   = 65536 // maximum DOS .COM file size

	// CGA/VGA attribute masks and ANSI SGR constants.
	attrBGShift   = 4
	attrMaskFG    = 0x07
	attrMaskBold  = 0x08
	attrMaskBlink = 0x80
	defaultAttr   = 0x07
	defaultFG     = 7
	defaultBG     = 0
	sgrReset      = 0
	sgrBold       = 1
	sgrBlink      = 5
	sgrFGBase     = 30
	sgrBGBase     = 40
	decimalBase   = 10
	colorCodeLen  = 3 // '~' + two hex digits

	format = "txt2com %s: %w"
)

type attrState struct {
	bold  bool
	blink bool
	fg    int
	bg    int
}

// IsCOM reports whether data contains a valid TXT2COM v1.1 header and payload.
func IsCOM(data []byte) bool {
	if !hasHeader(data) {
		return false
	}
	payloadLen := int(binary.LittleEndian.Uint16(data[lenOff : lenOff+wordBytes]))
	return payloadLen > 0 && dataOff+payloadLen <= len(data)
}

// Open opens the named TXT2COM v1.1 .COM file and decodes it.
func Open(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf(format, "open "+name, err)
	}
	defer func() {
		_ = f.Close()
	}()

	return Read(f)
}

// Read reads up to 64 KiB from r and decodes a TXT2COM v1.1 .COM file.
func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf(format, "read", err)
	}
	if len(data) > maxBytes {
		return nil, ErrFormat
	}
	return Decode(data)
}

// Decode returns the exact raw CP437 text payload stored in a TXT2COM v1.1
// .COM file, matching what the viewer writes when saving to disk.
func Decode(data []byte) ([]byte, error) {
	if !hasHeader(data) {
		return nil, ErrFormat
	}
	payloadLen := int(binary.LittleEndian.Uint16(data[lenOff : lenOff+wordBytes]))
	if payloadLen == 0 {
		return nil, ErrFormat
	}
	if dataOff+payloadLen > len(data) {
		return nil, ErrTruncated
	}
	return bytes.Clone(data[dataOff : dataOff+payloadLen]), nil
}

// DecodeANSI extracts the embedded CP437 text from a TXT2COM v1.1 .COM file
// and converts any ~XX CGA/VGA color attribute codes to ANSI SGR sequences.
func DecodeANSI(data []byte) ([]byte, error) {
	raw, err := Decode(data)
	if err != nil {
		return nil, err
	}
	return convertColors(raw), nil
}

func hasHeader(data []byte) bool {
	if len(data) < dataOff {
		return false
	}
	return string(data[:len(jumpPrefix)]) == jumpPrefix &&
		bytes.HasPrefix(data[sigOff:], []byte(signature))
}

func convertColors(src []byte) []byte {
	if !bytes.ContainsRune(src, '~') {
		return bytes.Clone(src)
	}

	out := make([]byte, 0, len(src))
	var curAttr byte
	hasAttr := false

	for i := 0; i < len(src); i++ {
		if src[i] == '~' && i+colorCodeLen <= len(src) {
			if attr, ok := parseHexByte(src[i+1], src[i+2]); ok {
				out, curAttr = appendSGR(out, curAttr, hasAttr, attr)
				hasAttr = true
				i += colorCodeLen - 1
				continue
			}
		}
		out = append(out, src[i])
	}
	if hasAttr && curAttr != defaultAttr {
		out = append(out, "\x1b[0m"...)
	}
	return out
}

func parseHexByte(hi, lo byte) (byte, bool) {
	h, ok1 := hexVal(hi)
	l, ok2 := hexVal(lo)
	if !ok1 || !ok2 {
		return 0, false
	}
	return (h << attrBGShift) | l, true
}

func hexVal(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'A' && b <= 'F':
		return b - 'A' + decimalBase, true
	case b >= 'a' && b <= 'f':
		return b - 'a' + decimalBase, true
	default:
		return 0, false
	}
}

func parseAttr(a byte) attrState {
	return attrState{
		bold:  (a & attrMaskBold) != 0,
		blink: (a & attrMaskBlink) != 0,
		fg:    int(a & attrMaskFG),
		bg:    int((a >> attrBGShift) & attrMaskFG),
	}
}

func cgaColor(idx int) int {
	// CGA attribute bits store RGB in BGR order.
	table := [8]int{0, 4, 2, 6, 1, 5, 3, 7}
	return table[idx]
}

func needsReset(cur, nxt attrState, next byte) bool {
	return (cur.bold && !nxt.bold) || (cur.blink && !nxt.blink) || next == defaultAttr
}

func appendSGRParam(buf []byte, sep bool, val int) ([]byte, bool) {
	if !sep {
		buf = append(buf, "\x1b["...)
	} else {
		buf = append(buf, ';')
	}
	return strconv.AppendInt(buf, int64(val), decimalBase), true
}

func appendSGR(buf []byte, prev byte, hasPrev bool, next byte) ([]byte, byte) {
	if hasPrev && prev == next {
		return buf, prev
	}

	nxt := parseAttr(next)
	needReset := !hasPrev
	cur := attrState{bold: false, blink: false, fg: defaultFG, bg: defaultBG}
	if hasPrev {
		cur = parseAttr(prev)
		needReset = needsReset(cur, nxt, next)
	}

	sep := false
	if needReset {
		buf, sep = appendSGRParam(buf, sep, sgrReset)
		cur = attrState{bold: false, blink: false, fg: defaultFG, bg: defaultBG}
	}
	if nxt.bold && !cur.bold {
		buf, sep = appendSGRParam(buf, sep, sgrBold)
	}
	if nxt.blink && !cur.blink {
		buf, sep = appendSGRParam(buf, sep, sgrBlink)
	}
	if nxt.fg != cur.fg {
		buf, sep = appendSGRParam(buf, sep, sgrFGBase+cgaColor(nxt.fg))
	}
	if nxt.bg != cur.bg {
		buf, sep = appendSGRParam(buf, sep, sgrBGBase+cgaColor(nxt.bg))
	}
	if sep {
		buf = append(buf, 'm')
	}
	return buf, next
}
