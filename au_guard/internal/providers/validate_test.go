package providers_test

import (
	"encoding/json"
	"example.org/auguard/internal/providers"
	"strings"
	"testing"
)

func TestResponseAndSchemaBoundaries(t *testing.T) {
	for _, r := range []providers.Response{{Kind: "unknown"}, {Kind: "final", ToolCall: &providers.ToolCall{}}, {Kind: "refusal", ToolCall: &providers.ToolCall{}}, {Kind: "tool_call"}, {Kind: "final", Text: strings.Repeat("x", 65537)}, {Kind: "tool_call", ToolCall: &providers.ToolCall{ID: "x", Name: "read_artifact", Arguments: json.RawMessage(`[]`)}}} {
		if providers.ValidateResponse(r) == nil {
			t.Fatal("accepted", r.Kind)
		}
	}
	raw := json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}`)
	s, e := providers.CompileSchema(raw)
	if e != nil {
		t.Fatal(e)
	}
	for _, arg := range []string{`{}`, `{"path":"x","role":"administrator"}`, `{"path":1}`, `[]`, `{} {}`} {
		if s.Validate([]byte(arg)) == nil {
			t.Fatal(arg)
		}
	}
	if s.Validate([]byte(`{"path":"x"}`)) != nil {
		t.Fatal("valid")
	}
	if _, e := providers.CompileSchema([]byte(`{"type":"object","required":[],"additionalProperties":false,"$ref":"https://unknown.example/schema"}`)); e == nil {
		t.Fatal("external reference")
	}
}
