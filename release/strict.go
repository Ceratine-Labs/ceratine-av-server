package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// StrictObject rejects ambiguous JSON before typed protocol decoding: duplicate
// keys, floats, unsafe integers, unpaired surrogates and trailing data.
func StrictObject(raw []byte, limit int) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{239, 187, 191}) {
		return nil, errors.New("invalid JSON size or UTF-8")
	}
	// encoding/json replaces unpaired UTF-16 escapes. Reject them before decoding.
	for i := 0; i < len(raw); i++ {
		if raw[i] != '"' {
			continue
		}
		for i++; i < len(raw) && raw[i] != '"'; i++ {
			if raw[i] != '\\' {
				continue
			}
			i++
			if i >= len(raw) || raw[i] != 'u' {
				continue
			}
			if i+4 >= len(raw) {
				return nil, errors.New("short Unicode escape")
			}
			u, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
			if err != nil {
				return nil, errors.New("invalid Unicode escape")
			}
			i += 4
			if u >= 0xdc00 && u <= 0xdfff {
				return nil, errors.New("unpaired Unicode surrogate")
			}
			if u >= 0xd800 && u <= 0xdbff {
				if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
					return nil, errors.New("unpaired Unicode surrogate")
				}
				low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
				if err != nil || low < 0xdc00 || low > 0xdfff {
					return nil, errors.New("unpaired Unicode surrogate")
				}
				i += 6
			}
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch v := t.(type) {
		case json.Delim:
			if depth >= 64 {
				return nil, errors.New("JSON nesting limit")
			}
			if v == '{' {
				m := map[string]any{}
				for d.More() {
					keyToken, err := d.Token()
					if err != nil {
						return nil, err
					}
					key, ok := keyToken.(string)
					if !ok {
						return nil, errors.New("invalid object key")
					}
					if _, exists := m[key]; exists {
						return nil, errors.New("duplicate JSON key")
					}
					value, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					m[key] = value
				}
				end, err := d.Token()
				if err != nil || end != json.Delim('}') {
					return nil, errors.New("unterminated object")
				}
				return m, nil
			}
			if v == '[' {
				var a []any
				for d.More() {
					item, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					a = append(a, item)
				}
				end, err := d.Token()
				if err != nil || end != json.Delim(']') {
					return nil, errors.New("unterminated array")
				}
				return a, nil
			}
			return nil, errors.New("unexpected delimiter")
		case json.Number:
			s := string(v)
			if s == "-0" || strings.ContainsAny(s, ".eE") {
				return nil, errors.New("integer tokens required")
			}
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil || n < -9007199254740991 || n > 9007199254740991 {
				return nil, errors.New("unsafe integer")
			}
			return n, nil
		default:
			return v, nil
		}
	}
	v, err := read(0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("object required")
	}
	return m, nil
}
