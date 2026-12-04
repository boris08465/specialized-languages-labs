package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/events"
	"example.org/auguard/internal/pipeline"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type ingestFunc func(context.Context, events.Event) (events.Decision, error)

func (f ingestFunc) Ingest(ctx context.Context, e events.Event) (events.Decision, error) {
	return f(ctx, e)
}

type readyFunc func(context.Context) error

func (f readyFunc) Ping(ctx context.Context) error { return f(ctx) }

var testOperatorToken = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("o", 32)))

func testServer() *Server {
	return &Server{Records: []authn.TokenRecord{{ActorID: "operator", Role: authn.Operator, SHA256: sha256.Sum256([]byte(testOperatorToken))}}, Ingestor: ingestFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		return (pipeline.RuleHandler{}).Handle(ctx, e)
	}), Readiness: readyFunc(func(ctx context.Context) error { return ctx.Err() })}
}

const validHTTPEvent = `{"id":"evt-001","kind":"auth","severity":2,"message":"PRIVATE_TEST_MARKER"}`

func TestHTTPRoutesAndInputs(t *testing.T) {
	api := testServer()
	handler := api.Handler()
	for _, tt := range []struct {
		name, method, path, body, ctype string
		status                          int
	}{
		{"health", "GET", "/healthz", "", "", 200}, {"ready", "GET", "/readyz", "", "", 200},
		{"valid", "POST", "/v1/events", validHTTPEvent, "application/json", 200},
		{"role", "POST", "/v1/events", `{"id":"x","kind":"auth","role":"administrator"}`, "application/json", 400},
		{"two", "POST", "/v1/events", validHTTPEvent + validHTTPEvent, "application/json", 400},
		{"severity", "POST", "/v1/events", `{"id":"x","kind":"auth","severity":11}`, "application/json", 422},
		{"large", "POST", "/v1/events", strings.Repeat("x", (1<<20)+1), "application/json", 413},
		{"method", "GET", "/v1/events", "", "", 405}, {"unknown", "GET", "/not-found", "", "", 404},
		{"type", "POST", "/v1/events", validHTTPEvent, "text/plain", 415},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
			if tt.ctype != "" {
				req.Header.Set("Content-Type", tt.ctype)
			}
			req.Header.Set("X-Request-ID", "client-chosen")
			req.Header.Set("Authorization", "Bearer "+testOperatorToken)
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			if out.Code != tt.status {
				t.Fatalf("status=%d want=%d body=%s", out.Code, tt.status, out.Body.String())
			}
			if id := out.Header().Get("X-Request-ID"); len(id) != 32 || id == "client-chosen" {
				t.Fatal("request ID is not server-generated")
			}
			if tt.status != 200 && strings.Contains(out.Body.String(), "PRIVATE_TEST_MARKER") {
				t.Fatal("request body leaked")
			}
			if tt.status == 405 && !strings.Contains(out.Body.String(), "method_not_allowed") {
				t.Fatal("405 is not JSON problem")
			}
			t.Logf("%s %s => %d", tt.method, tt.path, out.Code)
		})
	}
}

func TestHTTPReadinessUnavailable(t *testing.T) {
	api := testServer()
	api.Readiness = readyFunc(func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 500*time.Millisecond {
			t.Error("readiness deadline missing")
		}
		return errors.New("synthetic unavailable")
	})
	out := httptest.NewRecorder()
	api.Handler().ServeHTTP(out, httptest.NewRequest("GET", "/readyz", nil))
	if out.Code != 503 {
		t.Fatal(out.Code)
	}
}

type failRandom struct{}

func (failRandom) Read([]byte) (int, error) { return 0, errors.New("synthetic entropy failure") }
func TestHTTPRequestIDsAndSafeLogs(t *testing.T) {
	api := testServer()
	var logs bytes.Buffer
	api.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	handler := api.Handler()
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest("POST", "/v1/events", strings.NewReader(validHTTPEvent))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+testOperatorToken)
		req.Header.Set("Authorization", "Bearer "+testOperatorToken)
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		id := out.Header().Get("X-Request-ID")
		if seen[id] {
			t.Fatal("duplicate ID")
		}
		seen[id] = true
	}
	for _, marker := range []string{"PRIVATE_TEST_MARKER", "PRIVATE_AUTH_MARKER", "Authorization"} {
		if strings.Contains(logs.String(), marker) {
			t.Fatal("sensitive field in request log")
		}
	}
	api.random = failRandom{}
	out := httptest.NewRecorder()
	api.Handler().ServeHTTP(out, httptest.NewRequest("GET", "/healthz", nil))
	if out.Code != 503 {
		t.Fatal("entropy failure must fail closed")
	}
}

func TestHTTPContextAndLimits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	api := testServer()
	api.Ingestor = ingestFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		if ctx.Err() == nil {
			t.Error("request context lost")
		}
		return events.Decision{}, ctx.Err()
	})
	req := httptest.NewRequest("POST", "/v1/events", strings.NewReader(validHTTPEvent)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testOperatorToken)
	out := httptest.NewRecorder()
	api.Handler().ServeHTTP(out, req)
	if out.Code != 408 {
		t.Fatal("cancellation returned success")
	}
	srv := NewHTTPServer(ctx, "127.0.0.1:0", api.Handler())
	if srv.ReadHeaderTimeout != 2*time.Second || srv.ReadTimeout != 5*time.Second || srv.WriteTimeout != 5*time.Second || srv.IdleTimeout != 30*time.Second || srv.MaxHeaderBytes != 16<<10 || srv.BaseContext(nil) != ctx {
		t.Fatal("HTTP resource limits changed")
	}
}

func TestHTTPBaseContextShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	api := testServer()
	api.Ingestor = ingestFunc(func(ctx context.Context, _ events.Event) (events.Decision, error) {
		close(started)
		<-ctx.Done()
		return events.Decision{}, ctx.Err()
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewHTTPServer(ctx, listener.Addr().String(), api.Handler())
	defer srv.Close()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(listener) }()
	response := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest("POST", "http://"+listener.Addr().String()+"/v1/events", strings.NewReader(validHTTPEvent))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+testOperatorToken)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		response <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("handler not started")
	}
	cancel()
	shutdown, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := srv.Shutdown(shutdown); err != nil {
		t.Fatal(err)
	}
	select {
	case <-served:
	case <-time.After(time.Second):
		t.Fatal("server left behind")
	}
	select {
	case <-response:
	case <-time.After(time.Second):
		t.Fatal("request left behind")
	}
	t.Log("BaseContext cancellation reached active handler; Shutdown completed")
}
