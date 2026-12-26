package crc16_test

import (
	"testing"

	"github.com/bengarrett/library/crc16"
	"github.com/nalgeon/be"
)

func TestChecksum(t *testing.T) {
	t.Parallel()
	be.Equal(t, crc16.Checksum(nil), uint16(0))
	be.Equal(t, crc16.Checksum([]byte("123456789")), uint16(0xBB3D))
}
