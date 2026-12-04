package providers

import (
	"context"
	"encoding/json"
)

type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
}
type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}
type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type Request struct {
	Prompt   string     `json:"-"` // Compatibility with the introductory lab02 fixture.
	Messages []Message  `json:"messages"`
	Tools    []ToolSpec `json:"tools,omitempty"`
}

type Response struct {
	Text     string    `json:"text"`
	Kind     string    `json:"kind"`
	ToolCall *ToolCall `json:"tool_call,omitempty"`
}

type Model interface {
	Complete(context.Context, Request) (Response, error)
}
