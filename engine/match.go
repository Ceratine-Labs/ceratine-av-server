package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sort"
	"time"
)

type patternKey struct {
	rule, id string
	offset   int
}
type evaluation struct {
	program  *Program
	data     []byte
	budget   budget
	result   Result
	limits   Limits
	patterns map[patternKey]Truth
	peRead   bool
	peOffset int
	peTruth  Truth
	onMatch  func(string, string)
}

// Evaluate consumes an immutable, complete snapshot. Callers must not mutate
// snapshot until it returns. No caller-supplied digest is trusted.
func (p *Program) Evaluate(ctx context.Context, snapshot []byte, limits Limits) Result {
	return p.EvaluateWithObserver(ctx, snapshot, limits, nil)
}

// EvaluateWithObserver emits each confirmed detection before proceeding, so a
// supervisor can retain evidence if a worker is subsequently interrupted.
// The observer is trusted caller code and must not modify the snapshot or plan.
func (p *Program) EvaluateWithObserver(ctx context.Context, snapshot []byte, limits Limits, onMatch func(string, string)) Result {
	if limits.Work == 0 || limits.Work > MaxWork {
		limits.Work = MaxWork
	}
	if limits.Timeout <= 0 || limits.Timeout > 15*time.Second {
		limits.Timeout = 15 * time.Second
	}
	if limits.Matches <= 0 || limits.Matches > MaxMatches {
		limits.Matches = MaxMatches
	}
	if limits.Errors <= 0 || limits.Errors > MaxErrors {
		limits.Errors = MaxErrors
	}
	ctx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()
	e := &evaluation{onMatch: onMatch, program: p, data: snapshot, limits: limits, patterns: map[patternKey]Truth{}, budget: budget{ctx: ctx, max: limits.Work},
		result: Result{Engine: EngineID, Semantics: Semantics, Coverage: Coverage, Bytes: len(snapshot), Matches: []string{}, Errors: []string{}, RuleValues: map[string]Truth{}}}
	if p == nil {
		e.budget.stopped = errors.New("no validated rule plan")
		return e.finish()
	}
	if len(snapshot) > MaxFileBytes {
		e.budget.stopped = errors.New("snapshot exceeds file limit")
		return e.finish()
	}
	hash := sha256.New()
	for offset := 0; offset < len(snapshot); {
		end := min(offset+4096, len(snapshot))
		if !e.budget.spend(uint64(end - offset)) {
			return e.finish()
		}
		_, _ = hash.Write(snapshot[offset:end])
		offset = end
	}
	if !e.budget.spend(0) {
		return e.finish()
	}
	e.result.SHA256 = hex.EncodeToString(hash.Sum(nil))
	for _, id := range p.order {
		r := p.rules[id]
		if r.private {
			continue
		}
		value := e.rule(id)
		if value == True {
			if len(e.result.Matches) == limits.Matches {
				e.budget.stopped = errors.New("match output limit reached")
				break
			}
			e.result.Matches = append(e.result.Matches, id)
			if e.onMatch != nil {
				e.onMatch(id, e.result.SHA256)
			}
		}
		if e.budget.stopped != nil {
			break
		}
	}
	return e.finish()
}

func (e *evaluation) finish() Result {
	e.budget.spend(0)
	incomplete := e.budget.stopped != nil
	if e.program != nil {
		for _, id := range e.program.order {
			if e.program.rules[id].private {
				continue
			}
			value, exists := e.result.RuleValues[id]
			if !exists {
				value = Unknown
				e.result.RuleValues[id] = value
			}
			incomplete = incomplete || value == Unknown
		}
	}
	if e.budget.stopped != nil {
		e.diagnostic(e.budget.stopped.Error())
	}
	e.result.Outcome = "complete_no_match"
	if len(e.result.Matches) > 0 {
		e.result.Outcome = "complete_matches"
	}
	if incomplete {
		e.result.Outcome = "incomplete"
	}
	sort.Strings(e.result.Matches)
	e.result.Work = e.budget.used
	return e.result
}

func (e *evaluation) diagnostic(message string) {
	for _, old := range e.result.Errors {
		if old == message {
			return
		}
	}
	if len(e.result.Errors) == e.limits.Errors {
		if e.budget.stopped == nil {
			e.budget.stopped = errors.New("diagnostic output limit reached")
		}
		return
	}
	e.result.Errors = append(e.result.Errors, message)
}

func (e *evaluation) rule(id string) Truth {
	if value, ok := e.result.RuleValues[id]; ok {
		return value
	}
	r := e.program.rules[id]
	value := e.condition(r, r.condition)
	e.result.RuleValues[id] = value
	return value
}

func (e *evaluation) condition(r *rule, c *condition) Truth {
	if !e.budget.spend(1) {
		return Unknown
	}
	switch c.op {
	case "ref":
		return e.rule(c.id)
	case "pattern":
		return e.pattern(r, c.id, -1)
	case "at":
		return e.pattern(r, c.id, c.offset)
	case "sha256_eq":
		if c.value == e.result.SHA256 {
			return True
		}
		return False
	case "at_pe_entry":
		if !e.peRead {
			e.peRead = true
			e.peOffset, e.peTruth = e.entryPoint()
		}
		if e.peTruth != True {
			return e.peTruth
		}
		return e.pattern(r, c.id, e.peOffset)
	case "uint_eq":
		n := c.width / 8
		if c.offset > len(e.data)-n {
			return False
		}
		if !e.budget.spend(uint64(n)) {
			return Unknown
		}
		var value uint64
		if n == 2 {
			value = uint64(binary.LittleEndian.Uint16(e.data[c.offset:]))
		} else {
			value = uint64(binary.LittleEndian.Uint32(e.data[c.offset:]))
		}
		if value == c.number {
			return True
		}
		return False
	case "all", "any":
		unknown := false
		for _, arg := range c.args {
			v := e.condition(r, arg)
			if c.op == "all" && v == False {
				return False
			}
			if c.op == "any" && v == True {
				return True
			}
			unknown = unknown || v == Unknown
			if e.budget.stopped != nil {
				return Unknown
			}
		}
		if unknown {
			return Unknown
		}
		if c.op == "all" {
			return True
		}
		return False
	case "at_least":
		found, unknown := 0, 0
		for i, id := range c.patterns {
			switch e.pattern(r, id, -1) {
			case True:
				found++
			case Unknown:
				unknown++
			}
			if found >= c.count {
				return True
			}
			if found+unknown+len(c.patterns)-i-1 < c.count {
				return False
			}
			if e.budget.stopped != nil {
				return Unknown
			}
		}
		if found+unknown < c.count {
			return False
		}
		return Unknown
	}
	return Unknown // Compile rejects every unknown opcode.
}

func (e *evaluation) pattern(r *rule, id string, offset int) Truth {
	key := patternKey{r.id, id, offset}
	if result, ok := e.patterns[key]; ok {
		return result
	}
	p := r.patterns[id]
	current, next := make([]int, 0, p.max+1), make([]int, 0, p.max+1)
	marks := make([]uint32, p.max+1)
	generation := uint32(0)
	at := func(start int) Truth {
		if start < 0 || start > len(e.data)-p.min {
			return False
		}
		current = append(current[:0], 0)
		for _, t := range p.tokens {
			generation++
			next = next[:0]
			for _, pos := range current {
				if t.gap {
					for n := t.min; n <= t.max && pos+n <= p.max && start+pos+n <= len(e.data); n++ {
						if !e.budget.spend(1) {
							return Unknown
						}
						end := pos + n
						if marks[end] != generation {
							marks[end] = generation
							next = append(next, end)
						}
					}
				} else {
					end := pos + len(t.bytes)
					if end > p.max || start+end > len(e.data) {
						continue
					}
					matched := true
					for j, test := range t.bytes {
						if !e.budget.spend(2) {
							return Unknown
						}
						if e.data[start+pos+j]&test.mask != test.value {
							matched = false
							break
						}
					}
					if matched && marks[end] != generation {
						marks[end] = generation
						next = append(next, end)
					}
				}
			}
			if len(next) == 0 {
				return False
			}
			current, next = next, current
		}
		return True
	}
	var result Truth
	if offset >= 0 {
		result = at(offset)
	} else {
		result = False
		anchor := -1
		for i, b := range p.tokens[0].bytes {
			if b.mask == 255 {
				anchor = i
				break
			}
		}
		last := len(e.data) - p.min
		for start := 0; start <= last; {
			if anchor >= 0 {
				end := min(last+anchor+1, start+anchor+4096)
				window := e.data[start+anchor : end]
				// Charge the bounded window before searching it. Conservative
				// overcharging is preferable to examining unbudgeted bytes.
				if !e.budget.spend(uint64(len(window))) {
					result = Unknown
					break
				}
				index := bytes.IndexByte(window, p.tokens[0].bytes[anchor].value)
				if index < 0 {
					start += len(window)
					continue
				}
				start += index
			} else if !e.budget.spend(1) {
				result = Unknown
				break
			}
			result = at(start)
			if result != False {
				break
			}
			start++
		}
	}
	e.patterns[key] = result
	return result
}
