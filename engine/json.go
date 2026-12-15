package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

func strictJSON(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > MaxRulesBytes || !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{239, 187, 191}) {
		return nil, errors.New("invalid rules size or UTF-8")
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

func object(v any, keys ...string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != len(keys) {
		return nil, errors.New("unexpected or missing fields")
	}
	for _, key := range keys {
		if _, ok := m[key]; !ok {
			return nil, fmt.Errorf("missing field %s", key)
		}
	}
	return m, nil
}
func text(v any, max int) (string, error) {
	s, ok := v.(string)
	if !ok || utf8.RuneCountInString(s) < 1 || utf8.RuneCountInString(s) > max {
		return "", errors.New("invalid string length")
	}
	return s, nil
}
func identifier(v any) (string, error) {
	s, err := text(v, 64)
	if err != nil {
		return "", err
	}
	for i, c := range []byte(s) {
		if !(c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9') {
			return "", errors.New("invalid identifier")
		}
	}
	return s, nil
}
func number(v any, min, max int64) (int, error) {
	n, ok := v.(int64)
	if !ok || n < min || n > max {
		return 0, errors.New("integer outside range")
	}
	return int(n), nil
}
func list(v any, min, max int) ([]any, error) {
	a, ok := v.([]any)
	if !ok || len(a) < min || len(a) > max {
		return nil, errors.New("array outside bounds")
	}
	return a, nil
}
func hexText(v any, min, max int) (string, error) {
	s, err := text(v, max)
	if err != nil || len(s) < min || len(s)%2 != 0 {
		return "", errors.New("invalid hex string")
	}
	for _, c := range []byte(s) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", errors.New("lowercase hex required")
		}
	}
	return s, nil
}
