package engine

import (
	"errors"
	"fmt"
	"github.com/Ceratine-Labs/ceratine-av-server/internal/strictjson"
	"unicode/utf8"
)

func strictJSON(raw []byte) (map[string]any, error) { return strictjson.Object(raw, MaxRulesBytes) }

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
