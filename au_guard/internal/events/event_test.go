package events_test

import (
	"errors"
	"strings"
	"testing"

	"example.org/auguard/internal/events"
)

func validEvent() events.Event {
	return events.Event{ID: "demo_1", Kind: "auth", Severity: 2, Message: "fixture"}
}

func TestEventValidate(t *testing.T) {
	tests := []struct {
		name  string
		field string
		set   func(*events.Event)
		valid bool
	}{
		{"id_empty", "id", func(e *events.Event) { e.ID = "" }, false},
		{"id_one", "id", func(e *events.Event) { e.ID = "a" }, true},
		{"id_64", "id", func(e *events.Event) { e.ID = strings.Repeat("a", 64) }, true},
		{"id_65", "id", func(e *events.Event) { e.ID = strings.Repeat("a", 65) }, false},
		{"id_space", "id", func(e *events.Event) { e.ID = "demo 1" }, false},
		{"id_cyrillic", "id", func(e *events.Event) { e.ID = "я" }, false},
		{"id_allowed_ascii", "id", func(e *events.Event) { e.ID = "AZaz09_-" }, true},
		{"kind_auth", "kind", func(e *events.Event) { e.Kind = "auth" }, true},
		{"kind_file", "kind", func(e *events.Event) { e.Kind = "file" }, true},
		{"kind_process", "kind", func(e *events.Event) { e.Kind = "process" }, true},
		{"kind_unknown", "kind", func(e *events.Event) { e.Kind = "unknown" }, false},
		{"severity_0", "severity", func(e *events.Event) { e.Severity = 0 }, true},
		{"severity_10", "severity", func(e *events.Event) { e.Severity = 10 }, true},
		{"severity_minus_1", "severity", func(e *events.Event) { e.Severity = -1 }, false},
		{"severity_11", "severity", func(e *events.Event) { e.Severity = 11 }, false},
		{"message_empty", "message", func(e *events.Event) { e.Message = "" }, true},
		{"message_ascii_4096", "message", func(e *events.Event) { e.Message = strings.Repeat("a", 4096) }, true},
		{"message_ascii_4097", "message", func(e *events.Event) { e.Message = strings.Repeat("a", 4097) }, false},
		{"message_cyrillic_2048", "message", func(e *events.Event) { e.Message = strings.Repeat("я", 2048) }, true},
		{"message_cyrillic_2049", "message", func(e *events.Event) { e.Message = strings.Repeat("я", 2049) }, false},
		{"message_invalid_utf8", "message", func(e *events.Event) { e.Message = string([]byte{0xff}) }, false},
		{"artifact_empty", "artifact", func(e *events.Event) { e.Artifact = "" }, true},
		{"artifact_relative", "artifact", func(e *events.Event) { e.Artifact = "reports/a.json" }, true},
		{"artifact_256", "artifact", func(e *events.Event) { e.Artifact = strings.Repeat("a", 256) }, true},
		{"artifact_257", "artifact", func(e *events.Event) { e.Artifact = strings.Repeat("a", 257) }, false},
		{"artifact_absolute", "artifact", func(e *events.Event) { e.Artifact = "/tmp/a" }, false},
		{"artifact_dotdot", "artifact", func(e *events.Event) { e.Artifact = ".." }, false},
		{"artifact_parent", "artifact", func(e *events.Event) { e.Artifact = "../a" }, false},
		{"artifact_middle_parent", "artifact", func(e *events.Event) { e.Artifact = "a/../b" }, false},
		{"artifact_backslash", "artifact", func(e *events.Event) { e.Artifact = "reports\\a.json" }, false},
		{"artifact_nul", "artifact", func(e *events.Event) { e.Artifact = "a\x00b" }, false},
		{"artifact_dots_in_name", "artifact", func(e *events.Event) { e.Artifact = "a..b" }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := validEvent()
			tt.set(&e)
			before := e
			err := e.Validate()
			if e != before {
				t.Fatal("Validate changed the input")
			}
			if tt.valid {
				if err != nil {
					t.Fatalf("valid event rejected: %v", err)
				}
				return
			}
			if !errors.Is(err, events.ErrInvalidEvent) {
				t.Errorf("want ErrInvalidEvent, got %v", err)
			}
			var fieldErr *events.ValidationError
			if !errors.As(err, &fieldErr) || fieldErr.Field != tt.field {
				t.Errorf("want ValidationError for %s, got %v", tt.field, err)
			}
		})
	}
}

func TestEventValidationOrder(t *testing.T) {
	e := events.Event{ID: "", Kind: "unknown", Severity: -1,
		Message: string([]byte{0xff}), Artifact: "../a"}
	for _, field := range []string{"id", "kind", "severity", "message", "artifact"} {
		err := e.Validate()
		var fieldErr *events.ValidationError
		if !errors.As(err, &fieldErr) || fieldErr.Field != field {
			t.Fatalf("want first invalid field %s, got %v", field, err)
		}
		switch field {
		case "id":
			e.ID = "demo_1"
		case "kind":
			e.Kind = "auth"
		case "severity":
			e.Severity = 2
		case "message":
			e.Message = "fixture"
		case "artifact":
			e.Artifact = "reports/a.json"
		}
	}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidationErrorDoesNotExposeMessage(t *testing.T) {
	const marker = "PRIVATE_TEST_MARKER"
	e := validEvent()
	e.Message = marker
	e.Severity = 99
	err := e.Validate()
	if !errors.Is(err, events.ErrInvalidEvent) {
		t.Fatalf("want invalid event, got %v", err)
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatal("error contains the event message")
	}
	t.Logf("error contains only the field: %v", err)
}
