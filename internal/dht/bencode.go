package dht

import (
	"errors"
	"sort"
	"strconv"
)

const maxDepth = 8

var errMalformed = errors.New("malformed bencoding")

func encode(dst []byte, value any) []byte {
	switch v := value.(type) {
	case int64:
		dst = append(dst, 'i')
		dst = strconv.AppendInt(dst, v, 10)
		return append(dst, 'e')
	case []byte:
		dst = strconv.AppendInt(dst, int64(len(v)), 10)
		dst = append(dst, ':')
		return append(dst, v...)
	case string:
		return encode(dst, []byte(v))
	case []any:
		dst = append(dst, 'l')
		for _, item := range v {
			dst = encode(dst, item)
		}
		return append(dst, 'e')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		dst = append(dst, 'd')
		for _, k := range keys {
			dst = encode(dst, k)
			dst = encode(dst, v[k])
		}
		return append(dst, 'e')
	}
	panic("dht: value cannot be bencoded")
}

func decode(b []byte) (map[string]any, error) {
	value, rest, err := decodeValue(b, 0)
	if err != nil {
		return nil, err
	}
	dict, ok := value.(map[string]any)
	if !ok || len(rest) != 0 {
		return nil, errMalformed
	}
	return dict, nil
}

func decodeValue(b []byte, depth int) (any, []byte, error) {
	if len(b) == 0 || depth > maxDepth {
		return nil, nil, errMalformed
	}
	switch {
	case b[0] == 'i':
		end := indexByte(b, 'e')
		if end < 2 {
			return nil, nil, errMalformed
		}
		n, err := strconv.ParseInt(string(b[1:end]), 10, 64)
		if err != nil {
			return nil, nil, errMalformed
		}
		return n, b[end+1:], nil
	case b[0] >= '0' && b[0] <= '9':
		colon := indexByte(b, ':')
		if colon < 1 || colon > 6 {
			return nil, nil, errMalformed
		}
		n, err := strconv.Atoi(string(b[:colon]))
		if err != nil || n < 0 || n > len(b)-colon-1 {
			return nil, nil, errMalformed
		}
		return b[colon+1 : colon+1+n], b[colon+1+n:], nil
	case b[0] == 'l':
		b = b[1:]
		list := []any{}
		for {
			if len(b) == 0 {
				return nil, nil, errMalformed
			}
			if b[0] == 'e' {
				return list, b[1:], nil
			}
			item, rest, err := decodeValue(b, depth+1)
			if err != nil {
				return nil, nil, err
			}
			list = append(list, item)
			b = rest
		}
	case b[0] == 'd':
		b = b[1:]
		dict := map[string]any{}
		for {
			if len(b) == 0 {
				return nil, nil, errMalformed
			}
			if b[0] == 'e' {
				return dict, b[1:], nil
			}
			key, rest, err := decodeValue(b, depth+1)
			if err != nil {
				return nil, nil, err
			}
			name, ok := key.([]byte)
			if !ok {
				return nil, nil, errMalformed
			}
			item, rest, err := decodeValue(rest, depth+1)
			if err != nil {
				return nil, nil, err
			}
			dict[string(name)] = item
			b = rest
		}
	}
	return nil, nil, errMalformed
}

func indexByte(b []byte, want byte) int {
	for i, c := range b {
		if c == want {
			return i
		}
	}
	return -1
}

func bytesAt(dict map[string]any, key string) []byte {
	v, _ := dict[key].([]byte)
	return v
}

func dictAt(dict map[string]any, key string) map[string]any {
	v, _ := dict[key].(map[string]any)
	return v
}
