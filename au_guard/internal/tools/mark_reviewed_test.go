package tools

import (
	"testing"
)

func TestMarkCanonicalArguments(t *testing.T) {
	_, a, err := DecodeMarkReviewed([]byte(`{"event_id":"evt-007","resolution_code":"investigated"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := DecodeMarkReviewed([]byte(`{ "resolution_code":"investigated", "event_id":"evt-007" }`))
	if err != nil || a != b {
		t.Fatal("hash depends on formatting or key order")
	}
	for _, raw := range []string{`{"event_id":"evt-007","resolution_code":"investigated","hash":"fake"}`, `{"event_id":"evt-007","resolution_code":"unknown"}`, `{"event_id":"../bad","resolution_code":"investigated"}`, `{} {}`} {
		if _, _, err := DecodeMarkReviewed([]byte(raw)); err == nil {
			t.Fatal("invalid arguments accepted")
		}
	}
}
