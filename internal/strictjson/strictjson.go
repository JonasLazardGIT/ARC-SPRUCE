// Package strictjson decodes security-sensitive JSON with one unambiguous
// interpretation. It rejects unknown and duplicate object members, excessive
// nesting, and trailing values.
package strictjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

const maxDepth = 128

// Decode parses exactly one JSON value into dst and rejects unknown fields,
// duplicate object members, and trailing data.
func Decode(data []byte, dst any) error {
	if dst == nil {
		return fmt.Errorf("strict JSON destination is nil")
	}
	if err := RejectDuplicateKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return fmt.Errorf("trailing JSON: %w", err)
	}
	return nil
}

// RejectDuplicateKeys recursively checks that every JSON object member occurs
// exactly once. encoding/json otherwise accepts the last duplicate silently.
func RejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := consumeValue(dec, "$", 0); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return fmt.Errorf("trailing JSON: %w", err)
	}
	return nil
}

func consumeValue(dec *json.Decoder, path string, depth int) error {
	if dec == nil || depth > maxDepth {
		return fmt.Errorf("invalid or excessively nested JSON at %s", path)
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			member, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := member.(string)
			if !ok {
				return fmt.Errorf("non-string JSON object member at %s", path)
			}
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate JSON object member %q at %s", key, path)
			}
			seen[key] = struct{}{}
			if err := consumeValue(dec, path+"."+key, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return fmt.Errorf("malformed JSON object at %s", path)
		}
	case '[':
		for index := 0; dec.More(); index++ {
			if err := consumeValue(dec, fmt.Sprintf("%s[%d]", path, index), depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("malformed JSON array at %s", path)
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q at %s", delimiter, path)
	}
	return nil
}
