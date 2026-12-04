package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"example.org/auguard/internal/events"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Security contracts and their observable checks:
// Event/JSON/size rejection -> TestHTTPRejectsBeforeIngestor: calls==0.
// Trusted principal and role matrix -> policy.TestPolicyMatrix and authn tests.
// Approval actor/tool/target/hash/TTL -> store.TestApprovalCannotChangeArguments.
// Independent confirmer/consumed replay -> control tests and Store transitions.
// Event+decision+audit rollback -> store.TestEventAndAuditRollbackTogether.
// Apply failure/key conflict/replay -> store.TestIdempotencyRejectsChangedPayload.
// Concurrent same key -> store.TestIdempotencyConcurrentApplyOnce: one SQL row.
// No payload/Authorization in audit -> TestHTTPRejectsBeforeIngestor/log search.
type regressionIngestor struct {
	calls          int
	gotEvent       events.Event
	returnDecision events.Decision
	returnErr      error
}

func (s *regressionIngestor) Ingest(_ context.Context, e events.Event) (events.Decision, error) {
	s.calls++
	s.gotEvent = e
	return s.returnDecision, s.returnErr
}

func TestHTTPRejectsBeforeIngestor(t *testing.T) {
	for _, tt := range []struct {
		name, body, contentType string
		status, calls           int
	}{
		{"valid", validHTTPEvent, "application/json", 200, 1},
		{"unknown_field", `{"id":"evt-001","kind":"auth","role":"administrator"}`, "application/json", 400, 0},
		{"second_value", validHTTPEvent + validHTTPEvent, "application/json", 400, 0},
		{"content_type", validHTTPEvent, "text/plain", 415, 0},
		{"severity", `{"id":"evt-001","kind":"auth","severity":11}`, "application/json", 422, 0},
		{"body_limit", strings.Repeat("x", (1<<20)+1), "application/json", 413, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stub := &regressionIngestor{returnDecision: events.Decision{EventID: "evt-001", Action: "observe", Reason: "low_severity"}}
			api := testServer()
			api.Ingestor = stub
			var logs bytes.Buffer
			api.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			req := httptest.NewRequest(http.MethodPost, "/v1/events", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", tt.contentType)
			req.Header.Set("Authorization", "Bearer "+testOperatorToken)
			req.Header.Set("X-Request-ID", "user-chosen")
			rec := httptest.NewRecorder()
			api.Handler().ServeHTTP(rec, req)
			resp := rec.Result()
			defer resp.Body.Close()
			if resp.StatusCode != tt.status || stub.calls != tt.calls {
				t.Fatalf("status=%d calls=%d want status=%d calls=%d", resp.StatusCode, stub.calls, tt.status, tt.calls)
			}
			id := resp.Header.Get("X-Request-ID")
			if len(id) != 32 || id == "user-chosen" {
				t.Fatal("bad request ID")
			}
			if !strings.Contains(logs.String(), `"request_id":"`+id+`"`) {
				t.Fatal("response/log request ID differs")
			}
			for _, secret := range []string{"PRIVATE_TEST_MARKER", testOperatorToken, "Authorization"} {
				if strings.Contains(logs.String(), secret) {
					t.Fatal("sensitive marker in log")
				}
			}
			if tt.calls == 1 {
				var d events.Decision
				if json.Unmarshal(rec.Body.Bytes(), &d) != nil || d.EventID != stub.gotEvent.ID {
					t.Fatal("response not bound to accepted event")
				}
			}
			t.Logf("%s status=%d ingestor_calls=%d", tt.name, resp.StatusCode, stub.calls)
		})
	}
}
func TestRejectsSecondJSONValue(t *testing.T) {
	stub := &regressionIngestor{}
	api := testServer()
	api.Ingestor = stub
	rec := secureCall(api.Handler(), testOperatorToken, "/v1/events", validHTTPEvent+validHTTPEvent)
	if rec.Code != 400 || stub.calls != 0 {
		t.Fatal("second value reached application")
	}
}
