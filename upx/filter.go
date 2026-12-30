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

	// 32-bit x86 filters that mark transformed CALL/JMP targets with a tag byte.
	filterCall32Tag    = 0x24
	filterBoth32Tag    = 0x26
	filterBranch32Tag  = 0x46
	filterBranch32Wide = 0x49

	callOpcode      = 0xE8
	jumpOpcode      = 0xE9
	condPrefix      = 0x0F
	condJumpLow     = 0x80
	condJumpHigh    = 0x8F
	comBaseAddress  = 0x0100
	target32Mask    = 0x00FFFFFF
	operand32Size   = 4
	condOpLen       = 2
	condOperandSize = 6
)

func supportedFilter(id, format byte) bool {
	if format == formatWin32PE {
		switch id {
		case filterNone, filterCall32Tag, filterBoth32Tag, filterBranch32Tag, filterBranch32Wide:
			return true
		default:
			return false
		}
	}
	return id <= filterBothBigEndian
}

func unfilter(buf []byte, id, tag, format byte, limit int) error {
	if format == formatWin32PE {
		return unfilterPE(buf, id, tag, limit)
	}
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

func unfilterPE(buf []byte, id, tag byte, limit int) error {
	switch id {
	case filterNone:
		return nil
	case filterCall32Tag:
		restoreTargets32(buf, tag, false, false, limit)
	case filterBoth32Tag:
		restoreTargets32(buf, tag, true, false, limit)
	case filterBranch32Tag, filterBranch32Wide:
		restoreTargets32(buf, tag, true, true, limit)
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

// restoreTargets32 reverses UPX's tag-based 32-bit x86 CALL/JMP/Jcc filter.
// limit caps how many tagged matches are restored when extracted from the stub.
func restoreTargets32(buf []byte, tag byte, jumps, conditional bool, limit int) {
	if limit <= 0 {
		return
	}
	restored := 0
	for i := 0; i+operand32Size < len(buf) && restored < limit; i++ {
		opPos, ok := matchBranch32(buf, i, jumps, conditional)
		if !ok || opPos+operand32Size > len(buf) {
			continue
		}
		if buf[opPos] != tag {
			continue
		}
		value := binary.BigEndian.Uint32(buf[opPos:opPos+operand32Size]) & target32Mask
		value -= clampUint32(opPos)
		binary.LittleEndian.PutUint32(buf[opPos:opPos+operand32Size], value)
		i = opPos + operand32Size - 1
		restored++
	}
}

func matchBranch32(buf []byte, i int, jumps, conditional bool) (int, bool) {
	op := buf[i]
	if op == callOpcode || (jumps && op == jumpOpcode) {
		return i + 1, true
	}
	if conditional && op == condPrefix && i+condOperandSize <= len(buf) {
		next := buf[i+1]
		if next >= condJumpLow && next <= condJumpHigh {
			return i + condOpLen, true
		}
	}
	return 0, false
}
