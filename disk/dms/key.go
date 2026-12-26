package dms

import (
	"errors"
	"fmt"
	"io"
	"math"
)

var ErrKeyNotFound = errors.New("dms: encryption key not found")

// ReadWithKey reads and decrypts a DMS archive from r using a raw 16-bit seed key.
func ReadWithKey(r io.Reader, key uint16) (*Image, error) {
	hdr, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	var keyPtr *uint16
	if hdr.Encrypted() {
		seed := key
		keyPtr = &seed
	}
	return readImage(r, hdr, keyPtr)
}

// RecoverKey finds the 16-bit key needed to unlock an encrypted DMS archive.
//
// DMS turns the password into a 16-bit number, so only 65,536 keys are possible.
// For unencrypted archives, RecoverKey returns 0, nil.
func RecoverKey(r io.Reader) (uint16, error) {
	hdr, err := ReadHeader(r)
	if err != nil {
		return 0, err
	}
	if !hdr.Encrypted() {
		return 0, nil
	}
	const sampleTrackCount = 2
	samples, err := readSamples(r, sampleTrackCount)
	if err != nil {
		return 0, err
	}
	if len(samples) == 0 {
		return 0, ErrKeyNotFound
	}
	return find(samples)
}

// sample holds one raw track from an archive while searching for its key.
type sample struct {
	th  *trackHeader // track header settings
	raw []byte       // encrypted track bytes
}

// readSamples collects up to limit encrypted tracks from r.
func readSamples(r io.Reader, limit int) ([]sample, error) {
	var samples []sample
	for len(samples) < limit {
		th, err := readTrackHeader(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if th.packLen == 0 {
			continue
		}
		if th.num == trackFileID {
			skipErr := skipBytes(r, int64(th.packLen))
			if eof(skipErr) {
				break
			}
			if skipErr != nil {
				return nil, skipErr
			}
			continue
		}
		raw := make([]byte, th.packLen)
		_, err = io.ReadFull(r, raw)
		if err != nil {
			if eof(err) {
				break
			}
			return nil, fmt.Errorf(format, "read track data", err)
		}
		samples = append(samples, sample{th: th, raw: raw})
	}
	return samples, nil
}

// searcher holds the reusable buffers and decoders used while testing candidate keys.
type searcher struct {
	samples []sample // raw encrypted tracks to test
	work    [][]byte // reusable scratch buffers matching samples
	state   decoder  // decoder state for floppy tracks
	meta    decoder  // isolated decoder state for text blocks
}

// find tries every 16-bit key until one unpacks the sample tracks with matching checksums.
func find(samples []sample) (uint16, error) {
	work := make([][]byte, len(samples))
	for i, s := range samples {
		work[i] = make([]byte, len(s.raw))
	}
	sr := searcher{
		samples: samples,
		work:    work,
		state:   decoder{q: nil, m: nil, d: nil, h: nil},
		meta:    decoder{q: nil, m: nil, d: nil, h: nil},
	}
	var (
		first uint16
		found bool
	)
	for seed := range math.MaxUint16 + 1 {
		key := uint16(seed)
		boot, ok := sr.match(&key)
		if !ok {
			continue
		}
		if !found {
			first = uint16(seed)
			found = true
		}
		if samples[0].th.num == 0 && len(boot) >= 3 && string(boot[:3]) == "DOS" {
			return uint16(seed), nil
		}
	}
	if found {
		return first, nil
	}
	return 0, ErrKeyNotFound
}

// match tests key against the sample tracks and returns the unpacked bytes of the first track.
func (sr *searcher) match(key *uint16) ([]byte, bool) {
	sr.state.reset()
	var boot []byte
	for i, s := range sr.samples {
		buf := sr.work[i]
		copy(buf, s.raw)
		decryptBytes(buf, key)
		trackState := &sr.state
		if s.th.meta() {
			sr.meta.reset()
			trackState = &sr.meta
		}
		decoded, err := trackState.decode(buf, s.th)
		if err != nil {
			return nil, false
		}
		if s.th.unpLen > 0 && len(decoded) != s.th.unpLen {
			return nil, false
		}
		if checksum(decoded) != s.th.usum {
			return nil, false
		}
		if i == 0 {
			boot = decoded
		}
	}
	return boot, true
}

// checksum returns the 16-bit byte sum used to verify unpacked DMS tracks.
func checksum(data []byte) uint16 {
	var sum uint16
	for _, b := range data {
		sum += uint16(b)
	}
	return sum
}
