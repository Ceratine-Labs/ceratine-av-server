package engine

import (
	"encoding/binary"
	"math"
)

type peSection struct{ virtual, virtualEnd, raw, rawEnd, size uint64 }

func (e *evaluation) entryPoint() (int, Truth) {
	bad := func(reason string) (int, Truth) { e.diagnostic("PE: " + reason); return 0, Unknown }
	if !e.budget.spend(2) {
		return 0, Unknown
	}
	if len(e.data) < 2 || e.data[0] != 'M' || e.data[1] != 'Z' {
		return 0, False
	}
	if len(e.data) < 64 {
		return bad("truncated DOS header")
	}
	read16 := func(offset uint64) uint64 {
		if !e.budget.spend(3) {
			return 0
		}
		return uint64(binary.LittleEndian.Uint16(e.data[offset:]))
	}
	read32 := func(offset uint64) uint64 {
		if !e.budget.spend(5) {
			return 0
		}
		return uint64(binary.LittleEndian.Uint32(e.data[offset:]))
	}
	size := uint64(len(e.data))
	header := read32(0x3c)
	if header > size || size-header < 24 {
		return bad("header pointer or COFF header outside snapshot")
	}
	if !e.budget.spend(4) {
		return 0, Unknown
	}
	if string(e.data[header:header+4]) != "PE\x00\x00" {
		return 0, False
	}
	count, optSize := read16(header+6), read16(header+20)
	if count < 1 || count > 96 {
		return bad("section count outside bounds")
	}
	optional := header + 24
	if optSize < 2 || optional+optSize > size {
		return bad("truncated optional header")
	}
	magic := read16(optional)
	if magic != 0x10b && magic != 0x20b {
		return bad("unsupported optional header")
	}
	minimum := uint64(96)
	if magic == 0x20b {
		minimum = 112
	}
	if optSize < minimum {
		return bad("short optional header")
	}
	table := optional + optSize
	tableEnd := table + count*40
	if tableEnd > size {
		return bad("truncated section table")
	}
	entry := read32(optional + 16)
	if e.budget.stopped != nil {
		return 0, Unknown
	}
	if entry == 0 {
		return 0, False
	}
	headers := read32(optional + 60)
	if headers < tableEnd || headers > size {
		return bad("invalid header size")
	}
	sections := make([]peSection, 0, count)
	for i := uint64(0); i < count; i++ {
		at := table + i*40
		virtualSize, virtual, rawSize, raw := read32(at+8), read32(at+12), read32(at+16), read32(at+20)
		if e.budget.stopped != nil {
			return 0, Unknown
		}
		s := peSection{virtual: virtual, virtualEnd: virtual + max(virtualSize, rawSize), raw: raw, rawEnd: raw + rawSize, size: rawSize}
		if s.virtualEnd > math.MaxUint32 || s.rawEnd > math.MaxUint32 {
			return bad("section arithmetic overflow")
		}
		if rawSize > 0 && (raw < headers || s.rawEnd > size) {
			return bad("section raw range outside snapshot")
		}
		if s.virtualEnd > s.virtual && s.virtual < headers {
			return bad("section overlaps header mapping")
		}
		for _, prior := range sections {
			if s.virtual < s.virtualEnd && prior.virtual < prior.virtualEnd && s.virtual < prior.virtualEnd && prior.virtual < s.virtualEnd {
				return bad("overlapping virtual sections")
			}
			if s.raw < s.rawEnd && prior.raw < prior.rawEnd && s.raw < prior.rawEnd && prior.raw < s.rawEnd {
				return bad("overlapping raw sections")
			}
			if !e.budget.spend(1) {
				return 0, Unknown
			}
		}
		sections = append(sections, s)
	}
	if e.budget.stopped != nil {
		return 0, Unknown
	}
	if entry < headers {
		return int(entry), True
	}
	for _, section := range sections {
		if entry >= section.virtual && entry < section.virtualEnd {
			delta := entry - section.virtual
			if delta >= section.size {
				return bad("entry point is not file-backed")
			}
			return int(section.raw + delta), True
		}
	}
	return bad("unmapped entry point")
}
