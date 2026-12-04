package pipeline_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"example.org/auguard/internal/events"
	"example.org/auguard/internal/pipeline"
)

const jsonEvent = `{"id":"demo_1","kind":"auth","severity":2,"message":"fixture"}`

func TestJSONLSourceStrict(t *testing.T) {
	for _, tt := range []struct {
		name, input string
		want        error
	}{
		{"empty", "", io.EOF},
		{"blank", "\n", pipeline.ErrInvalidJSON},
		{"whitespace", "  \n", pipeline.ErrInvalidJSON},
		{"malformed", `{"id":`, pipeline.ErrInvalidJSON},
		{"unknown_field", `{"id":"demo_1","kind":"auth","severty":2}`, pipeline.ErrInvalidJSON},
		{"two_objects", jsonEvent + jsonEvent, pipeline.ErrTrailingJSON},
		{"trailing_garbage", jsonEvent + "?", pipeline.ErrTrailingJSON},
		{"invalid_event", `{"id":"demo_1","kind":"auth","severity":11}`, events.ErrInvalidEvent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			source := pipeline.NewJSONLSource(strings.NewReader(tt.input), 65536, 1000)
			got, err := source.Next(context.Background())
			if !errors.Is(err, tt.want) || got != (events.Event{}) {
				t.Fatalf("Next = %#v, %v; want zero and %v", got, err, tt.want)
			}
			if tt.want != io.EOF && errors.Is(err, io.EOF) {
				t.Fatal("invalid record masquerades as stream EOF")
			}
		})
	}
}

func TestJSONLLineBoundary(t *testing.T) {
	for _, ending := range []string{"", "\n", "\r\n"} {
		for _, n := range []int{65536, 65537} {
			name := "EOF"
			if ending == "\n" {
				name = "LF"
			}
			if ending == "\r\n" {
				name = "CRLF"
			}
			t.Run(name+"/"+stringBoundaryName(n), func(t *testing.T) {
				line := jsonEvent + strings.Repeat(" ", n-len(jsonEvent))
				source := pipeline.NewJSONLSource(strings.NewReader(line+ending), 65536, 1000)
				e, err := source.Next(context.Background())
				if n == 65536 {
					if err != nil || e.ID != "demo_1" {
						t.Fatalf("exact limit rejected: %v", err)
					}
				} else if !errors.Is(err, pipeline.ErrLineTooLong) || e != (events.Event{}) {
					t.Fatalf("oversized record accepted/truncated: %#v, %v", e, err)
				}
				t.Logf("content bytes=%d; accepted=%t", n, err == nil)
			})
		}
	}
}

func stringBoundaryName(n int) string {
	if n == 65536 {
		return "65536"
	}
	return "65537"
}

func TestJSONLSourceLastLineAndCRLF(t *testing.T) {
	source := pipeline.NewJSONLSource(strings.NewReader(jsonEvent+"\r\n"+jsonEvent), 65536, 1000)
	for i := 0; i < 2; i++ {
		if e, err := source.Next(context.Background()); err != nil || e.ID != "demo_1" {
			t.Fatalf("record %d: %#v, %v", i, e, err)
		}
	}
	if _, err := source.Next(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestJSONLSourceMaxEvents(t *testing.T) {
	for _, limit := range []int{1, 1000} {
		source := pipeline.NewJSONLSource(strings.NewReader(strings.Repeat(jsonEvent+"\n", limit+1)), 65536, limit)
		for i := 0; i < limit; i++ {
			if _, err := source.Next(context.Background()); err != nil {
				t.Fatalf("before limit: %v", err)
			}
		}
		if _, err := source.Next(context.Background()); !errors.Is(err, pipeline.ErrMaxEvents) {
			t.Fatalf("limit ignored: %v", err)
		}
	}
}

func TestJSONLSourceCancellationDoesNotRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	source := pipeline.NewJSONLSource(strings.NewReader(jsonEvent), 65536, 1000)
	if _, err := source.Next(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if e, err := source.Next(context.Background()); err != nil || e.ID != "demo_1" {
		t.Fatalf("canceled read consumed record: %#v %v", e, err)
	}
}

func TestJSONLSourceStreaming(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	source := pipeline.NewJSONLSource(r, 65536, 1000)
	done := make(chan error, 1)
	go func() { _, err := source.Next(context.Background()); done <- err }()
	if _, err := io.WriteString(w, jsonEvent+"\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("source waited for EOF instead of returning the first record")
	}
}

func TestJSONLSourceSafeError(t *testing.T) {
	source := pipeline.NewJSONLSource(strings.NewReader(`{"PRIVATE_TEST_MARKER":true}`), 65536, 1000)
	_, err := source.Next(context.Background())
	if err == nil || strings.Contains(err.Error(), "PRIVATE_TEST_MARKER") {
		t.Fatalf("unsafe error: %v", err)
	}
}
