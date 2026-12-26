// Package rle90 decompresses data encoded with [RLE90].
//
// [RLE90]: https://fileformats.archiveteam.org/wiki/RLE90
package rle90

const marker = 0x90 // escape byte marking a repeated byte run

// Decode expands RLE90 repeat sequences in data.
func Decode(data []byte) []byte {
	out := make([]byte, 0, len(data))
	var last byte
	for i := 0; i < len(data); i++ {
		b := data[i]
		if b != marker {
			out = append(out, b)
			last = b
			continue
		}
		i++
		if i >= len(data) {
			break
		}
		count := data[i]
		if count == 0 {
			out = append(out, marker)
			last = marker
			continue
		}
		for range count - 1 {
			out = append(out, last)
		}
	}
	return out
}
