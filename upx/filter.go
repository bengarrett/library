package upx

import "encoding/binary"

const (
	filterNone           = 0x00
	filterCalls          = 0x01
	filterJumps          = 0x02
	filterBoth           = 0x03
	filterCallsBigEndian = 0x04
	filterJumpsBigEndian = 0x05
	filterBothBigEndian  = 0x06

	callOpcode     = 0xE8
	jumpOpcode     = 0xE9
	comBaseAddress = 0x0100
)

func unfilter(buf []byte, id, format byte) error {
	base := uint16(0)
	if format == formatCOM {
		base = comBaseAddress
	}
	switch id {
	case filterNone:
		return nil
	case filterCalls:
		restoreTargets(buf, base, true, false, false)
	case filterJumps:
		restoreTargets(buf, base, false, true, false)
	case filterBoth:
		restoreTargets(buf, base, true, true, false)
	case filterCallsBigEndian:
		restoreTargets(buf, base, true, false, true)
	case filterJumpsBigEndian:
		restoreTargets(buf, base, false, true, true)
	case filterBothBigEndian:
		restoreTargets(buf, base, true, true, true)
	default:
		return ErrUnsupported
	}
	return nil
}

// restoreTargets converts 16-bit x86 CALL/JMP addresses back from absolute
// positions to relative offsets.
func restoreTargets(buf []byte, base uint16, calls, jumps, bigEndian bool) {
	for i := 0; i+2 < len(buf); i++ {
		opcode := buf[i]
		match := (calls && opcode == callOpcode) || (jumps && opcode == jumpOpcode)
		if !match {
			continue
		}
		var target uint16
		if bigEndian {
			target = binary.BigEndian.Uint16(buf[i+1 : i+3])
		} else {
			target = binary.LittleEndian.Uint16(buf[i+1 : i+3])
		}
		offset := uint16(i+1) + base
		binary.LittleEndian.PutUint16(buf[i+1:i+3], target-offset)
		i += 2
	}
}
