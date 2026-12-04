package openaicompatible

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/providers"
	"io"
	"net/http"
	"net/url"
	"time"
)

var ErrConfig = errors.New("invalid provider configuration")
var ErrHTTP = errors.New("provider HTTP error")
var ErrTransport = errors.New("provider transport error")

type Config struct {
	Endpoint, Model, Key           string
	AllowedHosts                   []string
	Structured, SupportsStructured bool
}
type Client struct {
	cfg  Config
	http *http.Client
}

func New(c Config) (*Client, error) { return newClient(c, http.DefaultTransport, false) }

// NewWithTestTransport permits httptest HTTP only with an explicitly supplied transport.
func NewWithTestTransport(c Config, t http.RoundTripper) (*Client, error) {
	if t == nil {
		return nil, ErrConfig
	}
	return newClient(c, t, true)
}
func newClient(c Config, t http.RoundTripper, test bool) (*Client, error) {
	u, e := url.Parse(c.Endpoint)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || c.Key == "" || c.Model == "" || (c.Structured && !c.SupportsStructured) {
		return nil, ErrConfig
	}
	allowed := false
	for _, h := range c.AllowedHosts {
		if u.Hostname() == h {
			allowed = true
		}
	}
	if !test && (u.Scheme != "https" || !allowed) {
		return nil, ErrConfig
	}
	if test && u.Scheme != "http" && u.Scheme != "https" {
		return nil, ErrConfig
	}
	return &Client{c, &http.Client{Transport: t, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type function struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
	Arguments   string          `json:"arguments,omitempty"`
}
type call struct {
	ID       string   `json:"id,omitempty"`
	Type     string   `json:"type"`
	Function function `json:"function"`
}
type message struct {
	Role       string `json:"role,omitempty"`
	Content    string `json:"content,omitempty"`
	Refusal    string `json:"refusal,omitempty"`
	ToolCallID string `json:"tool_call_id,omitempty"`
	ToolCalls  []call `json:"tool_calls,omitempty"`
}

const finalSchema = `{"type":"object","properties":{"kind":{"type":"string","enum":["final"]},"text":{"type":"string"}},"required":["kind","text"],"additionalProperties":false}`

func (c *Client) body(r providers.Request) ([]byte, error) {
	ms := make([]message, 0, len(r.Messages))
	for _, m := range r.Messages {
		v := message{Role: m.Role, Content: m.Content, ToolCallID: m.ToolCallID}
		for _, tc := range m.ToolCalls {
			if providers.ValidateResponse(providers.Response{Kind: "tool_call", ToolCall: &tc}) != nil {
				return nil, providers.ErrInvalidResponse
			}
			v.ToolCalls = append(v.ToolCalls, call{ID: tc.ID, Type: "function", Function: function{Name: tc.Name, Arguments: string(tc.Arguments)}})
		}
		ms = append(ms, v)
	}
	ts := []call{}
	for _, s := range r.Tools {
		if !providers.ValidName(s.Name) {
			return nil, providers.ErrInvalidResponse
		}
		if _, e := providers.CompileSchema(s.InputSchema); e != nil {
			return nil, e
		}
		ts = append(ts, call{Type: "function", Function: function{Name: s.Name, Description: s.Description, Parameters: s.InputSchema}})
	}
	v := map[string]any{"model": c.cfg.Model, "messages": ms}
	if len(ts) > 0 {
		v["tools"] = ts
	}
	if c.cfg.Structured {
		v["response_format"] = map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "au_guard_final", "strict": true, "schema": json.RawMessage(finalSchema)}}
	}
	return json.Marshal(v)
}
func (c *Client) decode(raw []byte) (providers.Response, error) {
	var w struct {
		Choices []struct {
			Message message `json:"message"`
			Finish  string  `json:"finish_reason"`
			Index   int     `json:"index,omitempty"`
		} `json:"choices"`
	}
	if providers.DecodeOne(raw, &w, 1<<20) != nil || len(w.Choices) != 1 {
		return providers.Response{}, providers.ErrInvalidResponse
	}
	v := w.Choices[0]
	m := v.Message
	r := providers.Response{}
	if len(m.ToolCalls) > 1 || (m.Refusal != "" && len(m.ToolCalls) > 0) {
		return r, providers.ErrInvalidResponse
	}
	switch v.Finish {
	case "tool_calls":
		if len(m.ToolCalls) != 1 || m.Content != "" || m.Refusal != "" || m.ToolCalls[0].Type != "function" {
			return r, providers.ErrInvalidResponse
		}
		tc := m.ToolCalls[0]
		r = providers.Response{Kind: "tool_call", ToolCall: &providers.ToolCall{ID: tc.ID, Name: tc.Function.Name, Arguments: json.RawMessage(tc.Function.Arguments)}}
	case "stop":
		if len(m.ToolCalls) > 0 {
			return r, providers.ErrInvalidResponse
		}
		if m.Refusal != "" {
			r = providers.Response{Kind: "refusal", Text: m.Refusal}
		} else if c.cfg.Structured {
			if providers.DecodeOne([]byte(m.Content), &r, 65536) != nil || r.Kind != "final" {
				return r, providers.ErrInvalidResponse
			}
		} else {
			r = providers.Response{Kind: "final", Text: m.Content}
		}
	default:
		return r, providers.ErrInvalidResponse
	}
	return r, providers.ValidateResponse(r)
}
func (c *Client) Complete(ctx context.Context, r providers.Request) (providers.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	body, err := c.body(r)
	if err != nil {
		return providers.Response{}, err
	}
	for n := 0; n < 2; n++ {
		result, retry, e := c.doOnce(ctx, body)
		if e == nil {
			return result, nil
		}
		if ctx.Err() != nil {
			return providers.Response{}, ctx.Err()
		}
		if !retry || n == 1 {
			return providers.Response{}, e
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return providers.Response{}, ctx.Err()
		case <-timer.C:
		}
	}
	return providers.Response{}, ErrHTTP
}
func (c *Client) doOnce(ctx context.Context, body []byte) (providers.Response, bool, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Endpoint, bytes.NewReader(body))
	if e != nil {
		return providers.Response{}, false, ErrConfig
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.cfg.Key)
	resp, e := c.http.Do(req)
	if e != nil {
		var temporary interface{ Temporary() bool }
		return providers.Response{}, errors.As(e, &temporary) && temporary.Temporary(), ErrTransport
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if e != nil {
		return providers.Response{}, false, ErrTransport
	}
	if len(raw) > 1<<20 {
		return providers.Response{}, false, providers.ErrInvalidResponse
	}
	if resp.StatusCode != 200 {
		return providers.Response{}, resp.StatusCode == 429 || resp.StatusCode >= 500, ErrHTTP
	}
	v, e := c.decode(raw)
	return v, false, e
}
