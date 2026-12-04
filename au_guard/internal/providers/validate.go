package providers

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/google/jsonschema-go/jsonschema"
	"io"
	"regexp"
	"unicode/utf8"
)

var ErrInvalidResponse = errors.New("invalid model response")
var namePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func ValidName(s string) bool { return namePattern.MatchString(s) }
func DecodeOne(raw []byte, dst any, max int) error {
	if len(raw) > max || !utf8.Valid(raw) {
		return ErrInvalidResponse
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return ErrInvalidResponse
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return ErrInvalidResponse
	}
	return nil
}
func Object(raw []byte) (map[string]any, error) {
	var v any
	if DecodeOne(raw, &v, 65536) != nil {
		return nil, ErrInvalidResponse
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, ErrInvalidResponse
	}
	return m, nil
}
func ValidateResponse(r Response) error {
	if len(r.Text) > 65536 || !utf8.ValidString(r.Text) {
		return ErrInvalidResponse
	}
	switch r.Kind {
	case "final", "refusal":
		if r.ToolCall != nil {
			return ErrInvalidResponse
		}
	case "tool_call":
		if r.Text != "" || r.ToolCall == nil || r.ToolCall.ID == "" || len(r.ToolCall.ID) > 128 || !ValidName(r.ToolCall.Name) {
			return ErrInvalidResponse
		}
		if _, e := Object(r.ToolCall.Arguments); e != nil {
			return e
		}
	default:
		return ErrInvalidResponse
	}
	return nil
}

type CompiledSchema struct{ resolved *jsonschema.Resolved }

func CompileSchema(raw []byte) (*CompiledSchema, error) {
	obj, err := Object(raw)
	if err != nil || obj["type"] != "object" || obj["additionalProperties"] != false {
		return nil, ErrInvalidResponse
	}
	if _, ok := obj["required"].([]any); !ok {
		return nil, ErrInvalidResponse
	}
	var forbidden func(any) bool
	forbidden = func(x any) bool {
		switch v := x.(type) {
		case map[string]any:
			for k, y := range v {
				if k == "$ref" || k == "$dynamicRef" || forbidden(y) {
					return true
				}
			}
		case []any:
			for _, y := range v {
				if forbidden(y) {
					return true
				}
			}
		}
		return false
	}
	if forbidden(obj) {
		return nil, ErrInvalidResponse
	}
	var s jsonschema.Schema
	if json.Unmarshal(raw, &s) != nil {
		return nil, ErrInvalidResponse
	}
	resolved, err := s.Resolve(&jsonschema.ResolveOptions{})
	if err != nil {
		return nil, ErrInvalidResponse
	}
	return &CompiledSchema{resolved}, nil
}
func (s *CompiledSchema) Validate(raw []byte) error {
	v, e := Object(raw)
	if e != nil {
		return e
	}
	if s.resolved.Validate(v) != nil {
		return ErrInvalidResponse
	}
	return nil
}
