package providers_test

import (
	"context"
	"errors"
	"testing"

	"example.org/auguard/internal/providers"
)

func TestReplayModelResponse(t *testing.T) {
	want := providers.Response{Text: "prepared fixture"}
	var model providers.Model = providers.NewReplayModel(want)
	got, err := model.Complete(context.Background(), providers.Request{Prompt: "synthetic input"})
	if err != nil || got != want {
		t.Fatalf("Complete = %#v, %v; want %#v, nil", got, err, want)
	}
}

func TestReplayModelCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	model := providers.NewReplayModel(providers.Response{Text: "prepared fixture"})
	got, err := model.Complete(ctx, providers.Request{})
	if !errors.Is(err, context.Canceled) || got != (providers.Response{}) {
		t.Fatalf("want zero response and cancellation, got %#v, %v", got, err)
	}
}
