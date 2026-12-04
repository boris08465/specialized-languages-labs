package pipeline_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"example.org/auguard/internal/events"
	"example.org/auguard/internal/pipeline"
)

func TestRuleHandlerThreshold(t *testing.T) {
	for _, tt := range []struct {
		severity int
		action   string
		reason   string
	}{
		{2, "observe", "low_severity"},
		{6, "observe", "low_severity"},
		{7, "review", "high_severity"},
		{9, "review", "high_severity"},
	} {
		t.Run(fmt.Sprintf("severity_%d", tt.severity), func(t *testing.T) {
			e := events.Event{ID: "demo_1", Kind: "auth", Severity: tt.severity}
			got, err := (pipeline.RuleHandler{}).Handle(context.Background(), e)
			want := events.Decision{EventID: e.ID, Action: tt.action, Reason: tt.reason}
			if err != nil || got != want {
				t.Fatalf("Handle = %#v, %v; want %#v, nil", got, err, want)
			}
			t.Logf("severity=%d -> %s/%s", tt.severity, got.Action, got.Reason)
		})
	}
}

func TestRuleHandlerInvalidEvent(t *testing.T) {
	e := events.Event{ID: "demo_1", Kind: "auth", Severity: 99, Message: "PRIVATE_TEST_MARKER"}
	got, err := (pipeline.RuleHandler{}).Handle(context.Background(), e)
	if got != (events.Decision{}) {
		t.Errorf("invalid event produced decision: %#v", got)
	}
	if !errors.Is(err, events.ErrInvalidEvent) {
		t.Errorf("errors.Is(ErrInvalidEvent) = false; error text: %v", err)
	}
	var fieldErr *events.ValidationError
	if !errors.As(err, &fieldErr) || fieldErr.Field != "severity" {
		t.Errorf("errors.As(ValidationError) did not return severity: %v", err)
	}
	if err == nil {
		t.Fatal("invalid event accepted")
	}
	if strings.Contains(err.Error(), e.Message) {
		t.Error("event message leaked into error")
	}
	t.Logf("error text: %v", err)
	t.Logf("errors.Is(ErrInvalidEvent)=%t; errors.As(ValidationError)=%t",
		errors.Is(err, events.ErrInvalidEvent), errors.As(err, &fieldErr))
}

func TestRuleHandlerContext(t *testing.T) {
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
			// An invalid event makes the required ordering observable: context wins.
			got, err := (pipeline.RuleHandler{}).Handle(tt.ctx, events.Event{})
			if got != (events.Decision{}) || !errors.Is(err, tt.want) {
				t.Fatalf("want zero decision and %v, got %#v, %v", tt.want, got, err)
			}
		})
	}
}
