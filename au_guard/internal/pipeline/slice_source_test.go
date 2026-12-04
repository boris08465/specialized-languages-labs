package pipeline_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"example.org/auguard/internal/events"
	"example.org/auguard/internal/pipeline"
)

func TestSliceSourceOrderAndEOF(t *testing.T) {
	items := []events.Event{{ID: "demo_1"}, {ID: "demo_2"}}
	source := pipeline.NewSliceSource(items)
	for i, want := range items {
		got, err := source.Next(context.Background())
		if err != nil || got != want {
			t.Fatalf("Next %d = %#v, %v; want %#v, nil", i+1, got, err, want)
		}
	}
	for call := 3; call <= 4; call++ {
		got, err := source.Next(context.Background())
		if !errors.Is(err, io.EOF) || got != (events.Event{}) {
			t.Fatalf("Next %d = %#v, %v; want zero event, EOF", call, got, err)
		}
	}
	t.Log("demo_1, demo_2, EOF, EOF")
}

func TestSliceSourceOwnsInput(t *testing.T) {
	want := events.Event{ID: "demo_1", Kind: "auth", Severity: 2, Message: "fixture"}
	items := []events.Event{want}
	source := pipeline.NewSliceSource(items)
	items[0] = events.Event{ID: "changed", Severity: 99}
	got, err := source.Next(context.Background())
	if err != nil || got != want {
		t.Fatalf("source changed with caller slice: %#v, %v", got, err)
	}
}

func TestSliceSourceContextDoesNotConsume(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer stop()
	for _, tt := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{"canceled", canceled, context.Canceled},
		{"deadline", expired, context.DeadlineExceeded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			want := events.Event{ID: "demo_1"}
			source := pipeline.NewSliceSource([]events.Event{want})
			got, err := source.Next(tt.ctx)
			if !errors.Is(err, tt.want) || got != (events.Event{}) {
				t.Fatalf("want zero event and %v, got %#v, %v", tt.want, got, err)
			}
			got, err = source.Next(context.Background())
			if err != nil || got != want {
				t.Fatalf("unsuccessful call consumed event: %#v, %v", got, err)
			}
			t.Log("context error preserved; next successful call still returns demo_1")
		})
	}
}

func TestSliceSourceEmpty(t *testing.T) {
	source := pipeline.NewSliceSource(nil)
	got, err := source.Next(context.Background())
	if got != (events.Event{}) || !errors.Is(err, io.EOF) {
		t.Fatalf("empty source = %#v, %v", got, err)
	}
}
