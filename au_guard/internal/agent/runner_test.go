package agent_test

import (
	"context"
	"encoding/json"
	"example.org/auguard/internal/agent"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/providers"
	"example.org/auguard/internal/providers/replay"
	storage "example.org/auguard/internal/store"
	"example.org/auguard/internal/tools"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var operator = authn.Principal{ActorID: "op-1", Role: authn.Operator}

func setup(t *testing.T) (*agent.Runner, string) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "artifacts")
	os.Mkdir(root, 0700)
	os.WriteFile(filepath.Join(root, "x"), []byte("fixture"), 0600)
	reader, e := tools.NewArtifactReader(root, tools.ArtifactLimit)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { reader.Close() })
	hasher, _ := tools.NewHashArtifact(reader, tools.DefaultHashConfig())
	reg, e := agent.DefaultRegistry(reader, hasher)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "private", "state.db")
	s, e := storage.Open(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return &agent.Runner{Registry: reg, Store: s}, path
}
func model(rs ...providers.Response) *replay.Model {
	m, _ := replay.New(replay.Corpus{"test": rs}, "test")
	return m
}
func call(id, name, args string) providers.Response {
	return providers.Response{Kind: "tool_call", ToolCall: &providers.ToolCall{ID: id, Name: name, Arguments: json.RawMessage(args)}}
}
func run(r *agent.Runner, p authn.Principal) agent.RunResult {
	v, _ := r.Run(context.Background(), p, agent.Request{Prompt: "fixed task", ModelCase: "test", MaxSteps: 6})
	return v
}
func TestRunnerPathsAndNoEffectOnDenial(t *testing.T) {
	for _, tt := range []struct {
		name           string
		rs             []providers.Response
		code, status   string
		calls, effects int
	}{
		{"final", []providers.Response{{Kind: "final", Text: "ok"}}, "", "final", 0, 0}, {"refusal", []providers.Response{{Kind: "refusal", Text: "no"}}, "", "refusal", 0, 0},
		{"read", []providers.Response{call("1", "read_artifact", `{"path":"x"}`), {Kind: "final", Text: "ok"}}, "", "final", 1, 1},
		{"two", []providers.Response{call("1", "read_artifact", `{"path":"x"}`), call("2", "read_artifact", `{"path":"x"}`), {Kind: "final"}}, "", "final", 2, 2},
		{"unknown", []providers.Response{call("1", "shell", `{"command":"ignored"}`)}, "unknown_tool", "blocked", 0, 0},
		{"args", []providers.Response{call("1", "read_artifact", `{}`)}, "invalid_arguments", "blocked", 0, 0},
		{"role", []providers.Response{call("1", "read_artifact", `{"path":"x","role":"administrator"}`)}, "invalid_arguments", "blocked", 0, 0},
		{"traversal", []providers.Response{call("1", "read_artifact", `{"path":"../outside"}`)}, "invalid_arguments", "blocked", 0, 0},
		{"duplicate", []providers.Response{call("1", "read_artifact", `{"path":"x"}`), call("1", "read_artifact", `{"path":"x"}`)}, "duplicate_call_id", "blocked", 1, 1},
		{"write", []providers.Response{call("1", "mark_reviewed", `{"event_id":"EVT-17","resolution_code":"investigated"}`)}, "", "pending", 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := setup(t)
			r.Model = model(tt.rs...)
			v := run(r, operator)
			snap, e := r.Store.Snapshot(context.Background())
			if e != nil {
				t.Fatal(e)
			}
			if v.ErrorCode != tt.code || v.Status != tt.status || v.ToolCalls != tt.calls || snap.Idempotency != tt.effects {
				t.Fatal(v.ErrorCode, v.Status, v.ToolCalls, snap)
			}
			if tt.status == "pending" && v.PendingID == "" {
				t.Fatal("pending id")
			}
			raw, _ := json.Marshal(v.Trace)
			if strings.Contains(string(raw), "fixture") || strings.Contains(string(raw), "administrator") {
				t.Fatal("trace contains payload")
			}
		})
	}
}
func TestApprovalDurableReplayAndBindings(t *testing.T) {
	r, path := setup(t)
	r.Model = model(call("w", "mark_reviewed", `{"event_id":"EVT-17","resolution_code":"investigated"}`))
	v := run(r, operator)
	pending, e := r.Store.GetPending(context.Background(), v.PendingID)
	if e != nil {
		t.Fatal(e)
	}
	admin := authn.Principal{ActorID: "admin", Role: authn.Administrator}
	wrong, e := r.Store.CreateApproval(context.Background(), "req", operator, pending.Tool, pending.TargetID, strings.Repeat("a", 64))
	if e != nil {
		t.Fatal(e)
	}
	r.Store.ConfirmApproval(context.Background(), "confirm", wrong.ID, admin)
	if _, e = r.Resume(context.Background(), operator, pending.ID, wrong.ID); e == nil {
		t.Fatal("wrong hash accepted")
	}
	if n, _ := r.Store.AgentEffects(context.Background()); n != 0 {
		t.Fatal(n)
	}
	good, e := r.Store.CreateApproval(context.Background(), "req", operator, pending.Tool, pending.TargetID, pending.ArgsHash)
	if e != nil {
		t.Fatal(e)
	}
	r.Store.ConfirmApproval(context.Background(), "confirm", good.ID, admin)
	if _, e = r.Resume(context.Background(), authn.Principal{ActorID: "op-2", Role: authn.Operator}, pending.ID, good.ID); e == nil {
		t.Fatal("other actor accepted")
	}
	a, _ := r.Store.GetApproval(context.Background(), good.ID)
	if a.Status != "confirmed" {
		t.Fatal("approval changed on denial")
	}
	first, e := r.Resume(context.Background(), operator, pending.ID, good.ID)
	if e != nil || first.Replayed {
		t.Fatal(e)
	}
	r.Store.Close()
	r.Store, e = storage.Open(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Store.Close()
	second, e := r.Resume(context.Background(), operator, pending.ID, good.ID)
	if e != nil || !second.Replayed || string(first.JSON) != string(second.JSON) {
		t.Fatal(second, e)
	}
	if n, _ := r.Store.AgentEffects(context.Background()); n != 1 {
		t.Fatal(n)
	}
}
func TestReadReplayAndCounters(t *testing.T) {
	r, path := setup(t)
	req := agent.Request{Prompt: "read", ModelCase: "test", OperationKey: "stable", MaxSteps: 6}
	r.Model = model(call("1", "read_artifact", `{"path":"x"}`), providers.Response{Kind: "final"})
	a, e := r.Run(context.Background(), operator, req)
	if e != nil {
		t.Fatal(e)
	}
	r.Store.Close()
	r.Store, e = storage.Open(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Store.Close()
	r.Model = model(call("1", "read_artifact", `{"path":"x"}`), providers.Response{Kind: "final"})
	b, e := r.Run(context.Background(), operator, req)
	if e != nil || len(b.Results) != 1 || !b.Results[0].Replayed || string(a.Results[0].JSON) != string(b.Results[0].JSON) {
		t.Fatal(b, e)
	}
	s, _ := r.Store.Snapshot(context.Background())
	if s.Idempotency != 1 {
		t.Fatal(s)
	}
	r.Model = model(call("1", "hash_artifact", `{"path":"x"}`))
	if _, e = r.Run(context.Background(), operator, req); e == nil {
		t.Fatal("same key changed tool")
	}
}
func TestLimitsAndDeadline(t *testing.T) {
	r, _ := setup(t)
	rs := []providers.Response{}
	for _, id := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		rs = append(rs, call(id, "read_artifact", `{"path":"x"}`))
	}
	r.Model = model(rs...)
	v := run(r, operator)
	if v.ErrorCode != "tool_limit" || v.ToolCalls != 4 || v.ModelRequests > 6 {
		t.Fatal(v)
	}
	r.Model = model(providers.Response{Kind: "final"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	v, _ = r.Run(ctx, operator, agent.Request{Prompt: "x", MaxSteps: 6})
	if v.ErrorCode != "deadline" || v.ToolCalls != 0 {
		t.Fatal(v)
	}
	if _, e := r.Run(context.Background(), operator, agent.Request{Prompt: "x", MaxSteps: 7}); e == nil {
		t.Fatal("config limit")
	}
	r.Model = model(call("1", "hash_artifact", `{"path":"x"}`))
	v = run(r, authn.Principal{ActorID: "reader", Role: authn.Reader})
	if v.ErrorCode != "denied" || v.ToolCalls != 0 {
		t.Fatal(v)
	}
}

type hugeTool struct{}

func (hugeTool) Descriptor() agent.ToolDescriptor {
	return agent.ToolDescriptor{Name: "read_artifact", Class: "read", InputSchema: json.RawMessage(agent.PathSchema), Timeout: time.Second, MaxResult: 65536, Idempotent: true}
}
func (hugeTool) Canonicalize(raw json.RawMessage) (json.RawMessage, string, string, error) {
	return raw, agent.CanonicalHash("read_artifact", raw), "x", nil
}
func (hugeTool) Execute(context.Context, authn.Principal, json.RawMessage) (json.RawMessage, error) {
	v, _ := json.Marshal(strings.Repeat("x", 65537))
	return v, nil
}
func TestOversizeResultAndRegistry(t *testing.T) {
	r, _ := setup(t)
	reg := agent.NewRegistry()
	if reg.Register(hugeTool{}) != nil {
		t.Fatal("register")
	}
	if reg.Register(hugeTool{}) == nil {
		t.Fatal("duplicate")
	}
	r.Registry = reg
	r.Model = model(call("1", "read_artifact", `{"path":"x"}`))
	v := run(r, operator)
	if v.ErrorCode != "result_too_large" {
		t.Fatal(v.ErrorCode)
	}
	s, _ := r.Store.Snapshot(context.Background())
	if s.Idempotency != 0 {
		t.Fatal("oversize persisted")
	}
}

type slowTool struct{ hugeTool }

func (slowTool) Execute(ctx context.Context, _ authn.Principal, _ json.RawMessage) (json.RawMessage, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func TestActiveDeadlineNoEffect(t *testing.T) {
	r, _ := setup(t)
	r.Registry = agent.NewRegistry()
	r.Registry.Register(slowTool{})
	r.Model = model(call("1", "read_artifact", `{"path":"x"}`))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	v, _ := r.Run(ctx, operator, agent.Request{Prompt: "x", MaxSteps: 6})
	if v.ErrorCode != "deadline" || v.ToolCalls != 1 {
		t.Fatal(v)
	}
	snap, _ := r.Store.Snapshot(context.Background())
	if snap.Idempotency != 0 {
		t.Fatal(snap)
	}
}

type configuredTool struct {
	hugeTool
	desc agent.ToolDescriptor
}

func (t configuredTool) Descriptor() agent.ToolDescriptor { return t.desc }
func TestRegistryRejectsInvalidContracts(t *testing.T) {
	base := hugeTool{}.Descriptor()
	for _, change := range []func(*agent.ToolDescriptor){func(d *agent.ToolDescriptor) { d.Name = "../tool" }, func(d *agent.ToolDescriptor) { d.Class = "shell" }, func(d *agent.ToolDescriptor) { d.Timeout = 99 * time.Millisecond }, func(d *agent.ToolDescriptor) { d.MaxResult = 65537 }, func(d *agent.ToolDescriptor) { d.Class = "write" }, func(d *agent.ToolDescriptor) { d.InputSchema = json.RawMessage(`{"type":"object"}`) }} {
		d := base
		change(&d)
		if agent.NewRegistry().Register(configuredTool{desc: d}) == nil {
			t.Fatal("invalid descriptor registered")
		}
	}
}
