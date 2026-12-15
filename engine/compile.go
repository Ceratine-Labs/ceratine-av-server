package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Compile validates every field, including unused private rules. The returned
// plan contains data only; it cannot run publisher-supplied code or imports.
func Compile(ctx context.Context, raw []byte) (*Program, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := strictJSON(raw)
	if err != nil {
		return nil, err
	}
	root, err = object(root, "format", "semantics", "provenance", "rules")
	if err != nil {
		return nil, err
	}
	if root["format"] != Format || root["semantics"] != Semantics {
		return nil, errors.New("unsupported rule format or semantics")
	}
	sources, err := list(root["provenance"], 1, 256)
	if err != nil {
		return nil, err
	}
	sourceIDs := map[string]bool{}
	for _, source := range sources {
		s, err := object(source, "id", "kind", "title", "authors", "origin", "revision", "sha256", "permission", "notice", "converter")
		if err != nil {
			return nil, err
		}
		id, err := identifier(s["id"])
		if err != nil || sourceIDs[id] {
			return nil, errors.New("invalid or duplicate source ID")
		}
		sourceIDs[id] = true
		for key, max := range map[string]int{"title": 256, "origin": 2048, "revision": 128, "permission": 128, "notice": 65536} {
			if _, err := text(s[key], max); err != nil {
				return nil, fmt.Errorf("source %s: %w", key, err)
			}
		}
		if _, err := hexText(s["sha256"], 64, 64); err != nil {
			return nil, err
		}
		authors, err := list(s["authors"], 1, 32)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, author := range authors {
			value, err := text(author, 256)
			if err != nil || seen[value] {
				return nil, errors.New("invalid or duplicate author")
			}
			seen[value] = true
		}
		switch s["kind"] {
		case "original":
			if s["converter"] != nil {
				return nil, errors.New("original source cannot declare a converter")
			}
		case "derived":
			c, err := object(s["converter"], "name", "version")
			if err != nil {
				return nil, err
			}
			for _, key := range []string{"name", "version"} {
				if _, err := text(c[key], 128); err != nil {
					return nil, err
				}
			}
		default:
			return nil, errors.New("unsupported source kind")
		}
	}
	rows, err := list(root["rules"], 1, 256)
	if err != nil {
		return nil, err
	}
	program := &Program{rules: map[string]*rule{}, artifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	totalPatterns, totalTokens, totalNodes, detections := 0, 0, 0, 0
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r, err := object(row, "id", "kind", "sources", "patterns", "condition")
		if err != nil {
			return nil, err
		}
		id, err := identifier(r["id"])
		if err != nil || program.rules[id] != nil {
			return nil, errors.New("invalid or duplicate rule ID")
		}
		compiled := &rule{id: id, patterns: map[string]*pattern{}}
		switch r["kind"] {
		case "private":
			compiled.private = true
		case "detection":
			detections++
		default:
			return nil, errors.New("unsupported rule kind")
		}
		sourceRefs, err := list(r["sources"], 1, 32)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, ref := range sourceRefs {
			source, err := identifier(ref)
			if err != nil || !sourceIDs[source] || seen[source] {
				return nil, errors.New("invalid source reference")
			}
			seen[source] = true
		}
		patterns, err := list(r["patterns"], 0, 256)
		if err != nil {
			return nil, err
		}
		totalPatterns += len(patterns)
		if totalPatterns > 1024 {
			return nil, errors.New("pattern count limit")
		}
		for _, item := range patterns {
			p, err := object(item, "id", "tokens")
			if err != nil {
				return nil, err
			}
			name, err := identifier(p["id"])
			if err != nil || compiled.patterns[name] != nil {
				return nil, errors.New("invalid or duplicate pattern ID")
			}
			pattern, expanded, err := compilePattern(p["tokens"])
			if err != nil {
				return nil, err
			}
			totalTokens += expanded
			if totalTokens > 131072 {
				return nil, errors.New("expanded token limit")
			}
			compiled.patterns[name] = pattern
		}
		nodes := 0
		compiled.condition, err = compileCondition(r["condition"], compiled.patterns, 1, &nodes)
		if err != nil {
			return nil, err
		}
		totalNodes += nodes
		if totalNodes > 8192 {
			return nil, errors.New("AST node limit")
		}
		program.rules[id] = compiled
		program.order = append(program.order, id)
	}
	if detections == 0 {
		return nil, errors.New("a detection rule is required")
	}
	graph := map[string]map[string]bool{}
	for _, r := range program.rules {
		refs := map[string]bool{}
		var walk func(*condition) error
		walk = func(c *condition) error {
			if c.op == "ref" {
				target := program.rules[c.id]
				if target == nil || !target.private {
					return errors.New("reference must name a private rule")
				}
				refs[c.id] = true
			}
			for _, child := range c.args {
				if err := walk(child); err != nil {
					return err
				}
			}
			return nil
		}
		if err := walk(r.condition); err != nil {
			return nil, err
		}
		graph[r.id] = refs
	}
	visiting, depths := map[string]bool{}, map[string]int{}
	var depth func(string) (int, error)
	depth = func(id string) (int, error) {
		if visiting[id] {
			return 0, errors.New("private reference cycle")
		}
		if depths[id] != 0 {
			return depths[id], nil
		}
		visiting[id] = true
		longest := 1
		for ref := range graph[id] {
			n, err := depth(ref)
			if err != nil {
				return 0, err
			}
			longest = max(longest, n+1)
		}
		if longest > 32 {
			return 0, errors.New("private reference depth limit")
		}
		visiting[id] = false
		depths[id] = longest
		return longest, nil
	}
	for id := range graph {
		if _, err := depth(id); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Strings(program.order)
	if program.planBytes() > 32<<20 {
		return nil, errors.New("compiled plan size limit")
	}
	return program, nil
}

func compilePattern(v any) (*pattern, int, error) {
	rows, err := list(v, 1, 1024)
	if err != nil {
		return nil, 0, err
	}
	p := &pattern{}
	expanded, gaps := 0, 0
	constrained := false
	lastGap := false
	for i, row := range rows {
		m, ok := row.(map[string]any)
		if !ok {
			return nil, 0, errors.New("invalid pattern token")
		}
		switch m["op"] {
		case "bytes":
			m, err = object(m, "op", "value", "mask")
			if err != nil {
				return nil, 0, err
			}
			value, err := hexText(m["value"], 2, 8192)
			if err != nil {
				return nil, 0, err
			}
			mask, err := hexText(m["mask"], 2, 8192)
			if err != nil || len(value) != len(mask) {
				return nil, 0, errors.New("invalid mask length")
			}
			vb, _ := hex.DecodeString(value)
			mb, _ := hex.DecodeString(mask)
			t := token{}
			for j, b := range vb {
				m := mb[j]
				if (m != 0 && m != 15 && m != 240 && m != 255) || b & ^m != 0 {
					return nil, 0, errors.New("noncanonical mask or value")
				}
				t.bytes = append(t.bytes, byteTest{b, m})
				constrained = constrained || m != 0
			}
			p.tokens = append(p.tokens, t)
			p.min += len(vb)
			p.max += len(vb)
			expanded += len(vb)
			lastGap = false
		case "gap":
			m, err = object(m, "op", "min", "max")
			if err != nil {
				return nil, 0, err
			}
			lo, err := number(m["min"], 0, 1024)
			if err != nil {
				return nil, 0, err
			}
			hi, err := number(m["max"], int64(lo), 1024)
			if err != nil {
				return nil, 0, err
			}
			if i == 0 || i == len(rows)-1 || lastGap {
				return nil, 0, errors.New("invalid gap position")
			}
			p.tokens = append(p.tokens, token{gap: true, min: lo, max: hi})
			p.min += lo
			p.max += hi
			expanded++
			gaps++
			lastGap = true
		default:
			return nil, 0, errors.New("unsupported pattern token")
		}
		if p.max > 4096 || gaps > 8 {
			return nil, 0, errors.New("pattern span or gap limit")
		}
	}
	if !constrained {
		return nil, 0, errors.New("pattern must contain a constrained nibble")
	}
	return p, expanded, nil
}

func compileCondition(v any, patterns map[string]*pattern, depth int, nodes *int) (*condition, error) {
	(*nodes)++
	if depth > 32 || *nodes > 512 {
		return nil, errors.New("condition depth or node limit")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("invalid condition")
	}
	op, ok := m["op"].(string)
	if !ok {
		return nil, errors.New("missing condition operation")
	}
	c := &condition{op: op}
	keys := []string{"op"}
	switch op {
	case "pattern", "at_pe_entry":
		keys = append(keys, "id")
	case "at":
		keys = append(keys, "id", "offset")
	case "sha256_eq":
		keys = append(keys, "value")
	case "uint_eq":
		keys = append(keys, "width", "offset", "value")
	case "all", "any":
		keys = append(keys, "args")
	case "at_least":
		keys = append(keys, "count", "patterns")
	case "ref":
		keys = append(keys, "rule")
	default:
		return nil, errors.New("unsupported condition operation")
	}
	if _, err := object(m, keys...); err != nil {
		return nil, err
	}
	var err error
	if op == "pattern" || op == "at" || op == "at_pe_entry" {
		c.id, err = identifier(m["id"])
		if err != nil || patterns[c.id] == nil {
			return nil, errors.New("unknown pattern reference")
		}
	}
	if op == "at" || op == "uint_eq" {
		c.offset, err = number(m["offset"], 0, MaxFileBytes-1)
		if err != nil {
			return nil, err
		}
	}
	switch op {
	case "sha256_eq":
		c.value, err = hexText(m["value"], 64, 64)
	case "uint_eq":
		c.width, err = number(m["width"], 16, 32)
		if err != nil || (c.width != 16 && c.width != 32) {
			return nil, errors.New("unsupported uint width")
		}
		n, ok := m["value"].(int64)
		if !ok || n < 0 || uint64(n) >= uint64(1)<<c.width {
			return nil, errors.New("uint value outside width")
		}
		c.number = uint64(n)
	case "all", "any":
		args, e := list(m["args"], 1, 256)
		if e != nil {
			return nil, e
		}
		for _, arg := range args {
			child, e := compileCondition(arg, patterns, depth+1, nodes)
			if e != nil {
				return nil, e
			}
			c.args = append(c.args, child)
		}
	case "at_least":
		refs, e := list(m["patterns"], 1, 256)
		if e != nil {
			return nil, e
		}
		seen := map[string]bool{}
		for _, ref := range refs {
			id, e := identifier(ref)
			if e != nil || patterns[id] == nil || seen[id] {
				return nil, errors.New("invalid threshold pattern set")
			}
			seen[id] = true
			c.patterns = append(c.patterns, id)
		}
		c.count, err = number(m["count"], 1, int64(len(refs)))
	case "ref":
		c.id, err = identifier(m["rule"])
	}
	return c, err
}
