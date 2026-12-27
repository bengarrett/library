// Package thedraw decodes TheDraw .COM screen save files into CP437 ANSI text.
//
// TheDraw was a popular DOS ANSI/ASCII art editor by Ian E. Davis (TheSoft
// Programming Services), with its final official release v4.63 in October 1993.
// Its self-displaying .COM screen saves use one of two stubs sharing a common
// header: a 176-byte (0xB0) raw VRAM copy stub or a 240-byte (0xF0) 8086 RLE
// decoder stub.
package thedraw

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
	ErrFormat    = errors.New("thedraw: invalid screen save")
	ErrTruncated = errors.New("thedraw: truncated data")
)

const (
	// Common header layout.
	signature    = "TheDraw COM file Screen Save\x1a"
	jumpPrefix   = "\xeb\x3d\x90"
	sigOff       = 9
	payloadOff   = 4
	rowsOff      = 4
	colsOff      = 5
	startOff     = 7
	stubEntryOff = 0x3f

	// Stub sizes and geometry limits.
	rawStubSize = 0xb0 // 176-byte header + raw VRAM copy stub
	rleStubSize = 0xf0 // 240-byte header + 8086 RLE decoder stub
	wordBytes   = 2
	cellBytes   = 2 // character + attribute bytes per VGA text cell
	defaultCols = 80
	maxCols     = 160
	maxRows     = 2000
	maxBytes    = 65536 // maximum DOS .COM file size

	// RLE opcodes.
	opFGMax   = 0x10
	opBGMax   = 0x18
	opNewline = 0x18
	opSpace   = 0x19
	opRepeat  = 0x1a
	opBlink   = 0x1b

	// CGA/VGA attribute bit masks and ANSI SGR constants.
	attrBGShift   = 4
	attrMaskFG    = 0x07
	attrMaskBold  = 0x08
	attrMaskHi    = 0xf0 // background + blink nibble
	attrMaskNoBG  = 0x8f // foreground + blink (clears background)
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
	charESC       = 0x1b
	dosEOF        = 0x1a

	format = "thedraw %s: %w"
)

type cell struct {
	ch   byte
	attr byte
}

type attrState struct {
	bold  bool
	blink bool
	fg    int
	bg    int
}

type rleGrid struct {
	baseRow int
	curRow  int
	curCol  int
	attr    byte
	rows    [][]cell
}

// IsCOM reports whether data contains a valid raw (0xB0) or RLE-compressed (0xF0)
// TheDraw .COM screen save header and payload.
func IsCOM(data []byte) bool {
	if !hasHeader(data) {
		return false
	}
	if _, _, _, ok := rawSpan(data); ok {
		return true
	}
	if len(data) < rleStubSize {
		return false
	}
	payloadLen := int(binary.LittleEndian.Uint16(data[payloadOff : payloadOff+wordBytes]))
	return payloadLen > 0 && rleStubSize+payloadLen <= len(data)
}

// Open opens the named TheDraw .COM file and decodes it to ANSI text.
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

// Read reads up to 64 KiB from r and decodes a raw or RLE-compressed TheDraw
// .COM screen save into ANSI text.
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

// Decode decodes a raw (0xB0) or RLE-compressed (0xF0) TheDraw .COM screen save
// into CP437 ANSI text.
func Decode(data []byte) ([]byte, error) {
	if !hasHeader(data) {
		return nil, ErrFormat
	}

	if rows, cols, need, ok := rawSpan(data); ok {
		grid := decodeRaw(data[rawStubSize:rawStubSize+need], rows, cols)
		return makeANSI(grid, cols), nil
	}

	if len(data) < rleStubSize {
		return nil, ErrTruncated
	}
	payloadLen := int(binary.LittleEndian.Uint16(data[payloadOff : payloadOff+wordBytes]))
	if payloadLen == 0 {
		return nil, ErrFormat
	}
	if rleStubSize+payloadLen > len(data) {
		return nil, ErrTruncated
	}

	payload := data[rleStubSize : rleStubSize+payloadLen]
	cursor := int(binary.LittleEndian.Uint16(data[startOff : startOff+wordBytes]))
	rows := decodeGrid(payload, cursor)
	return makeANSI(rows, defaultCols), nil
}

func hasHeader(data []byte) bool {
	if len(data) < rawStubSize {
		return false
	}
	return string(data[:len(jumpPrefix)]) == jumpPrefix &&
		bytes.HasPrefix(data[sigOff:], []byte(signature))
}

func rawSpan(data []byte) (int, int, int, bool) {
	if len(data) < rawStubSize {
		return 0, 0, 0, false
	}

	// The 176-byte raw stub loads SI from CS:01B0h (file offset 0xB0).
	leaRaw := []byte{0x8d, 0x36, 0xb0, 0x01}
	movRaw := []byte{0xbe, 0xb0, 0x01}
	stub := data[stubEntryOff:rawStubSize]
	if !bytes.Contains(stub, leaRaw) && !bytes.Contains(stub, movRaw) {
		return 0, 0, 0, false
	}

	rows := int(data[rowsOff])
	cols := int(binary.LittleEndian.Uint16(data[colsOff : colsOff+wordBytes]))
	if rows <= 0 || rows > maxRows || cols <= 0 || cols > maxCols {
		return 0, 0, 0, false
	}

	need := rows * cols * cellBytes
	if rawStubSize+need > len(data) {
		return 0, 0, 0, false
	}
	return rows, cols, need, true
}

func decodeRaw(payload []byte, rowCount, cols int) [][]cell {
	rows := make([][]cell, rowCount)
	pos := 0
	for r := range rowCount {
		row := make([]cell, cols)
		for c := range cols {
			row[c] = cell{ch: payload[pos], attr: payload[pos+1]}
			pos += cellBytes
		}
		rows[r] = row
	}
	return rows
}

func decodeGrid(payload []byte, cursor int) [][]cell {
	const rowStride = defaultCols * cellBytes
	baseRow := min(cursor/rowStride, maxRows-1)
	g := &rleGrid{
		baseRow: baseRow,
		curRow:  baseRow,
		curCol:  (cursor % rowStride) / cellBytes,
		attr:    0,
		rows:    nil,
	}
	for i := 0; i < len(payload); {
		var ok bool
		if i, ok = g.step(payload, i); !ok {
			return g.rows
		}
	}
	return g.rows
}

func (g *rleGrid) putCell(ch byte) {
	if g.curRow >= maxRows {
		return
	}
	if g.curCol >= defaultCols {
		g.curRow += g.curCol / defaultCols
		g.curCol %= defaultCols
		if g.curRow >= maxRows {
			return
		}
	}
	for len(g.rows) <= g.curRow {
		g.rows = append(g.rows, make([]cell, defaultCols))
	}
	g.rows[g.curRow][g.curCol] = cell{ch: ch, attr: g.attr}
	g.curCol++
}

func (g *rleGrid) putRepeat(ch byte, count int) {
	for range count {
		g.putCell(ch)
	}
}

func (g *rleGrid) step(payload []byte, i int) (int, bool) {
	b := payload[i]
	i++
	switch {
	case b == opBlink:
		g.attr ^= attrMaskBlink
	case b < opFGMax:
		g.attr = (g.attr & attrMaskHi) | b
	case b == opNewline:
		g.baseRow++
		g.curRow = g.baseRow
		g.curCol = 0
	case b < opBGMax:
		g.attr = (g.attr & attrMaskNoBG) | ((b - opFGMax) << attrBGShift)
	case b == opSpace:
		if i >= len(payload) {
			return i, false
		}
		g.putRepeat(' ', int(payload[i])+1)
		i++
	case b == opRepeat:
		if i+1 >= len(payload) {
			return i, false
		}
		g.putRepeat(payload[i+1], int(payload[i])+1)
		i += wordBytes
	default:
		g.putCell(b)
	}
	return i, true
}

func isBlankCell(c cell) bool {
	return (c.ch == 0 || c.ch == ' ') && (c.attr&attrMaskHi) == 0
}

func trimBlank(rows [][]cell) [][]cell {
	end := len(rows)
	for end > 0 {
		blank := true
		for _, c := range rows[end-1] {
			if !isBlankCell(c) {
				blank = false
				break
			}
		}
		if !blank {
			break
		}
		end--
	}
	return rows[:end]
}

func usedLen(row []cell) int {
	end := len(row)
	for end > 0 && isBlankCell(row[end-1]) {
		end--
	}
	return end
}

func sanitize(b byte) byte {
	switch b {
	case 0, '\r', '\n', dosEOF, charESC:
		return ' '
	default:
		return b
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

func appendSGRParam(buf []byte, sep bool, val int) ([]byte, bool) {
	if !sep {
		buf = append(buf, "\x1b["...)
	} else {
		buf = append(buf, ';')
	}
	return strconv.AppendInt(buf, int64(val), decimalBase), true
}

func needsReset(cur, nxt attrState, next byte) bool {
	return (cur.bold && !nxt.bold) || (cur.blink && !nxt.blink) || next == defaultAttr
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

func makeANSI(rows [][]cell, cols int) []byte {
	rows = trimBlank(rows)
	if len(rows) == 0 {
		return nil
	}

	var out []byte
	var curAttr byte
	hasAttr := false

	for i, row := range rows {
		used := usedLen(row)
		for _, c := range row[:used] {
			out, curAttr = appendSGR(out, curAttr, hasAttr, c.attr)
			hasAttr = true
			out = append(out, sanitize(c.ch))
		}
		if i < len(rows)-1 && used < cols {
			if hasAttr && (curAttr&attrMaskHi) != 0 {
				out = append(out, "\x1b[0m"...)
				curAttr = defaultAttr
			}
			out = append(out, "\r\n"...)
		}
	}
	if hasAttr && curAttr != defaultAttr {
		out = append(out, "\x1b[0m"...)
	}
	return out
}
