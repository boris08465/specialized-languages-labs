package openaicompatible_test

import (
	"context"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/providers"
	p "example.org/auguard/internal/providers/openaicompatible"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const schema = `{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}`
const final = `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`

func TestWireAndRoundtrip(t *testing.T) {
	var count atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := count.Add(1)
		var body map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("request")
		}
		if !strings.Contains(string(body["tools"]), `"parameters":`) {
			t.Error("schema missing")
		}
		if n == 1 {
			w.Write([]byte(`{"choices":[{"message":{"tool_calls":[{"id":"fx","type":"function","function":{"name":"read_artifact","arguments":"{\"path\":\"x\"}"}}]},"finish_reason":"tool_calls"}]}`))
		} else {
			if !strings.Contains(string(body["messages"]), `"tool_call_id":"fx"`) || !strings.Contains(string(body["messages"]), `"arguments":"{\"path\":\"x\"}"`) {
				t.Error("tool linkage missing")
			}
			w.Write([]byte(final))
		}
	}))
	defer s.Close()
	c, _ := p.NewWithTestTransport(p.Config{Endpoint: s.URL, Model: "configured-model", Key: "test-secret"}, s.Client().Transport)
	req := providers.Request{Messages: []providers.Message{{Role: "user", Content: "read"}}, Tools: []providers.ToolSpec{{Name: "read_artifact", InputSchema: json.RawMessage(schema)}}}
	got, e := c.Complete(context.Background(), req)
	if e != nil || got.Kind != "tool_call" || got.ToolCall.ID != "fx" {
		t.Fatal(got, e)
	}
	req.Messages = append(req.Messages, providers.Message{Role: "assistant", ToolCalls: []providers.ToolCall{*got.ToolCall}}, providers.Message{Role: "tool", ToolCallID: "fx", Content: `{"content":"bounded"}`})
	got, e = c.Complete(context.Background(), req)
	if e != nil || got.Text != "ok" {
		t.Fatal(got, e)
	}
}
func TestFailuresAndAttemptBounds(t *testing.T) {
	for _, tt := range []struct {
		name, body   string
		status, want int
		hang         bool
	}{
		{"unknown", `{"extra":"SECRET","choices":[]}`, 200, 1, false}, {"trailing", final + final, 200, 1, false}, {"large", strings.Repeat("x", (1<<20)+1), 200, 1, false}, {"empty", `{"choices":[]}`, 200, 1, false},
		{"multi", `{"choices":[{"message":{"tool_calls":[{},{}]},"finish_reason":"tool_calls"}]}`, 200, 1, false}, {"reason", `{"choices":[{"message":{},"finish_reason":"length"}]}`, 200, 1, false},
		{"unauthorized", "SECRET", 401, 1, false}, {"rate", "SECRET", 429, 2, false}, {"unavailable", "SECRET", 503, 2, false}, {"timeout", "", 200, 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if tt.hang {
					select {
					case <-r.Context().Done():
					case <-release:
					}
					return
				}
				w.WriteHeader(tt.status)
				w.Write([]byte(tt.body))
			}))
			defer s.Close()
			defer close(release)
			c, e := p.NewWithTestTransport(p.Config{Endpoint: s.URL, Model: "x", Key: "SECRET"}, s.Client().Transport)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			_, e = c.Complete(ctx, providers.Request{})
			if e == nil || calls.Load() != int32(tt.want) || strings.Contains(e.Error(), "SECRET") {
				t.Fatal(e, calls.Load())
			}
			if tt.hang && !errors.Is(e, context.DeadlineExceeded) {
				t.Fatal(e)
			}
		})
	}
}
func TestConfigAndStructured(t *testing.T) {
	if _, e := p.New(p.Config{Endpoint: "http://example.org", Model: "x", Key: "x", AllowedHosts: []string{"example.org"}}); e == nil {
		t.Fatal("HTTP")
	}
	if _, e := p.New(p.Config{Endpoint: "https://unknown.example", Model: "x", Key: "x"}); e == nil {
		t.Fatal("allowlist")
	}
	if _, e := p.New(p.Config{Endpoint: "https://example.org", Model: "x", Key: "x", AllowedHosts: []string{"example.org"}, Structured: true}); e == nil {
		t.Fatal("capability")
	}
	var calls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer target.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer s.Close()
	c, _ := p.NewWithTestTransport(p.Config{Endpoint: s.URL, Model: "x", Key: "x"}, s.Client().Transport)
	if _, e := c.Complete(context.Background(), providers.Request{}); e == nil || calls.Load() != 0 {
		t.Fatal("redirect")
	}
	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v map[string]json.RawMessage
		json.NewDecoder(r.Body).Decode(&v)
		if !strings.Contains(string(v["response_format"]), `"strict":true`) {
			t.Error("structured request")
		}
		w.Write([]byte(`{"choices":[{"message":{"content":"{\"kind\":\"final\",\"text\":\"yes\"}"},"finish_reason":"stop"}]}`))
	}))
	defer s2.Close()
	c, _ = p.NewWithTestTransport(p.Config{Endpoint: s2.URL, Model: "x", Key: "x", Structured: true, SupportsStructured: true}, s2.Client().Transport)
	if r, e := c.Complete(context.Background(), providers.Request{}); e != nil || r.Text != "yes" {
		t.Fatal(r, e)
	}
}
