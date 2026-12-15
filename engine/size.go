package engine

import "unsafe"

// planBytes conservatively accounts retained plan allocations, slice capacities,
// strings and map overhead. The separate 256 MiB kernel cap also covers parsing,
// runtime overhead and evaluation scratch space. No serialized plan is trusted.
func (p *Program) planBytes() uint64 {
	textSize := func(s string) uint64 { return uint64(len(s)) + 64 }
	size := uint64(unsafe.Sizeof(*p)) + uint64(cap(p.order))*16 + 256 + uint64(len(p.rules))*192
	size += textSize(p.artifactSHA256)
	var walk func(*condition) uint64
	walk = func(c *condition) uint64 {
		n := uint64(unsafe.Sizeof(*c)) + 64 + textSize(c.op) + textSize(c.id) + textSize(c.value) + uint64(cap(c.args))*8 + uint64(cap(c.patterns))*16
		for _, id := range c.patterns {
			n += textSize(id)
		}
		for _, child := range c.args {
			n += walk(child)
		}
		return n
	}
	for _, id := range p.order {
		size += textSize(id)
	}
	for id, r := range p.rules {
		size += textSize(id) + textSize(r.id) + uint64(unsafe.Sizeof(*r)) + 256 + uint64(len(r.patterns))*192 + walk(r.condition)
		for id, pattern := range r.patterns {
			size += textSize(id) + uint64(unsafe.Sizeof(*pattern)) + 64 + uint64(cap(pattern.tokens))*uint64(unsafe.Sizeof(token{}))
			for _, token := range pattern.tokens {
				size += uint64(cap(token.bytes))*uint64(unsafe.Sizeof(byteTest{})) + 64
			}
		}
	}
	return size
}
