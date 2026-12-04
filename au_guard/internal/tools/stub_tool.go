package tools

import (
	"context"
	"encoding/json"
)

// StubTool owns its fixture and returns a fresh copy for each invocation.
type StubTool struct {
	name   string
	result json.RawMessage
}

func NewStubTool(name string, result json.RawMessage) *StubTool {
	return &StubTool{name: name, result: append(json.RawMessage(nil), result...)}
}

func (t *StubTool) Name() string { return t.name }

func (t *StubTool) Run(ctx context.Context, _ json.RawMessage) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return append(json.RawMessage(nil), t.result...), nil
}

var _ Tool = (*StubTool)(nil)
