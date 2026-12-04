package tools_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"example.org/auguard/internal/tools"
)

func TestStubToolCopiesResult(t *testing.T) {
	const want = `{"ok":true}`
	input := json.RawMessage(want)
	var tool tools.Tool = tools.NewStubTool("fixture", input)
	input[0] = '['
	if tool.Name() != "fixture" {
		t.Fatalf("Name = %q", tool.Name())
	}
	first, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil || string(first) != want {
		t.Fatalf("Run = %s, %v; want %s", first, err, want)
	}
	first[0] = '['
	second, err := tool.Run(context.Background(), nil)
	if err != nil || string(second) != want {
		t.Fatalf("previous result changed next response: %s, %v", second, err)
	}
	t.Log("caller input and earlier output cannot change the stored JSON result")
}

func TestStubToolCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tool := tools.NewStubTool("fixture", json.RawMessage(`{"ok":true}`))
	got, err := tool.Run(ctx, nil)
	if got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("want nil result and cancellation, got %s, %v", got, err)
	}
}
