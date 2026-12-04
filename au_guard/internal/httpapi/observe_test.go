package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"example.org/auguard/internal/events"
	"example.org/auguard/internal/observe"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunCorrelationAndPrivateDebug(t *testing.T) {
	api := testServer()
	api.Ingestor = &regressionIngestor{returnDecision: events.Decision{EventID: "evt-1", Action: "observe", Reason: "low_severity"}}
	var logs bytes.Buffer
	api.Logger = observe.New(&logs)
	body := `{"id":"evt-1","kind":"auth","message":"PRIVATE_RUN_PAYLOAD"}`
	rec := secureCall(api.Handler(), testOperatorToken, "/v1/events", body)
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	id := rec.Header().Get("X-Run-ID")
	if len(id) != 32 || id == rec.Header().Get("X-Request-ID") {
		t.Fatal("IDs not independent")
	}
	var count int
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var fields map[string]any
		if json.Unmarshal([]byte(line), &fields) != nil {
			t.Fatal("not JSON")
		}
		if fields["run_id"] == id {
			count++
		}
	}
	if count < 2 {
		t.Fatal("no correlated start/completion")
	}
	for _, secret := range []string{"PRIVATE_RUN_PAYLOAD", testOperatorToken, "Authorization"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("log leak")
		}
	}
	logs.Reset()
	bad := secureCall(api.Handler(), testOperatorToken, "/v1/events", body+body)
	if bad.Code != 400 || !strings.Contains(logs.String(), `"category":"bad_json"`) {
		t.Fatal("error category")
	}
	req := httptest.NewRequest("GET", "/debug/pprof/", nil)
	res := httptest.NewRecorder()
	api.Handler().ServeHTTP(res, req)
	if res.Code != 404 {
		t.Fatal("debug on API")
	}
	res = httptest.NewRecorder()
	DebugHandler().ServeHTTP(res, req)
	if res.Code != 200 {
		t.Fatal("private mux")
	}
	srv := NewDebugServer(context.Background(), "127.0.0.1:6060")
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.MaxHeaderBytes <= 0 {
		t.Fatal("unbounded debug")
	}
}
