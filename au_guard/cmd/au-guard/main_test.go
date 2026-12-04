package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"testing"

	"example.org/auguard/internal/events"
	"example.org/auguard/internal/pipeline"
)

type testHandler struct{}

func (testHandler) Handle(_ context.Context, e events.Event) (events.Decision, error) {
	return events.Decision{EventID: e.ID, Action: "observe", Reason: "test_rule"}, nil
}

var _ pipeline.EventHandler = testHandler{}

func TestProcessReplaceableHandler(t *testing.T) {
	source := pipeline.NewSliceSource([]events.Event{{ID: "demo_1", Kind: "auth", Severity: 9}})
	var output bytes.Buffer
	if err := process(context.Background(), source, testHandler{}, &output); err != nil {
		t.Fatal(err)
	}
	want := "{\"event_id\":\"demo_1\",\"action\":\"observe\",\"reason\":\"test_rule\"}\n"
	if output.String() != want {
		t.Fatalf("output = %q, want %q", output.String(), want)
	}
	t.Logf("%s", bytes.TrimSpace(output.Bytes()))
}

func TestProcessEmptySource(t *testing.T) {
	var output bytes.Buffer
	err := process(context.Background(), pipeline.NewSliceSource(nil), testHandler{}, &output)
	if err != nil || output.Len() != 0 {
		t.Fatalf("empty source: output=%q, err=%v", output.String(), err)
	}
}

type errorSource struct{ err error }

func (s errorSource) Next(context.Context) (events.Event, error) {
	return events.Event{}, s.err
}

func TestProcessReadError(t *testing.T) {
	cause := errors.New("synthetic read failure")
	var output bytes.Buffer
	err := process(context.Background(), errorSource{cause}, testHandler{}, &output)
	if !errors.Is(err, cause) || output.Len() != 0 {
		t.Fatalf("read error lost or output emitted: %v, %q", err, output.String())
	}
}

func TestProcessWrappedEOF(t *testing.T) {
	var output bytes.Buffer
	source := errorSource{fmt.Errorf("synthetic end: %w", io.EOF)}
	if err := process(context.Background(), source, testHandler{}, &output); err != nil || output.Len() != 0 {
		t.Fatalf("wrapped EOF: %v, output=%q", err, output.String())
	}
}

func TestProcessCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var output bytes.Buffer
	source := pipeline.NewSliceSource([]events.Event{{ID: "demo_1", Kind: "auth"}})
	err := process(ctx, source, pipeline.RuleHandler{}, &output)
	if !errors.Is(err, context.Canceled) || output.Len() != 0 {
		t.Fatalf("want canceled with no output, got %v, %q", err, output.String())
	}
}

func TestProcessInvalidEventKeepsEarlierDecision(t *testing.T) {
	source := pipeline.NewSliceSource([]events.Event{
		{ID: "demo_1", Kind: "auth", Severity: 2},
		{ID: "demo_2", Kind: "file", Severity: 99},
		{ID: "demo_3", Kind: "process", Severity: 7},
	})
	var output bytes.Buffer
	err := process(context.Background(), source, pipeline.RuleHandler{}, &output)
	var fieldErr *events.ValidationError
	if !errors.Is(err, events.ErrInvalidEvent) || !errors.As(err, &fieldErr) || fieldErr.Field != "severity" {
		t.Fatalf("want wrapped severity error, got %v", err)
	}
	decoder := json.NewDecoder(&output)
	var got events.Decision
	if err := decoder.Decode(&got); err != nil {
		t.Fatal(err)
	}
	want := events.Decision{EventID: "demo_1", Action: "observe", Reason: "low_severity"}
	if got != want {
		t.Fatalf("first output = %#v, want %#v", got, want)
	}
	if err := decoder.Decode(&got); !errors.Is(err, io.EOF) {
		t.Fatalf("unexpected second output: %#v, %v", got, err)
	}
	next, err := source.Next(context.Background())
	if err != nil || next.ID != "demo_3" {
		t.Fatalf("processing continued after invalid event: %#v, %v", next, err)
	}
}

type errorWriter struct{ err error }

func (w errorWriter) Write([]byte) (int, error) { return 0, w.err }

func TestProcessWriteError(t *testing.T) {
	cause := errors.New("synthetic write failure")
	source := pipeline.NewSliceSource([]events.Event{{ID: "demo_1", Kind: "auth"}})
	err := process(context.Background(), source, testHandler{}, errorWriter{cause})
	if !errors.Is(err, cause) {
		t.Fatalf("write error lost: %v", err)
	}
}
