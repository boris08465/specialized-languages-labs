package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/control"
	"example.org/auguard/internal/policy"
	"example.org/auguard/internal/providers"
	storage "example.org/auguard/internal/store"
	"example.org/auguard/internal/tools"
	"os"
	"sort"
	"time"
)

type Trace struct {
	RunID       string `json:"run_id"`
	Step        int    `json:"step"`
	ModelCase   string `json:"model_case"`
	Kind        string `json:"kind"`
	ToolName    string `json:"tool_name,omitempty"`
	ArgsHash    string `json:"args_sha256,omitempty"`
	Policy      string `json:"policy_decision"`
	EffectID    string `json:"effect_id,omitempty"`
	ResultBytes int    `json:"result_bytes"`
	DurationMS  int64  `json:"duration_ms"`
	ErrorCode   string `json:"error_code"`
}
type ResultRecord struct {
	Tool, CallID, Key string
	JSON              json.RawMessage
	Replayed          bool
}
type RunResult struct {
	RunID, Status, Text, PendingID, ErrorCode    string
	Steps, ModelRequests, ToolCalls, ResultBytes int
	Trace                                        []Trace
	Results                                      []ResultRecord `json:"-"`
}
type Request struct {
	Prompt, ModelCase, OperationKey string
	MaxSteps                        int
}
type Runner struct {
	Model    providers.Model
	Registry *Registry
	Store    *storage.Store
	Now      func() time.Time
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}
func code(e error) string {
	switch {
	case errors.Is(e, context.DeadlineExceeded), errors.Is(e, context.Canceled):
		return "deadline"
	case errors.Is(e, tools.ErrArtifactTooLarge):
		return "artifact_too_large"
	case errors.Is(e, tools.ErrNotRegular):
		return "not_regular"
	case errors.Is(e, os.ErrNotExist):
		return "not_found"
	case errors.Is(e, tools.ErrArtifactPath), errors.Is(e, os.ErrPermission):
		return "denied"
	case errors.Is(e, storage.ErrIdempotencyConflict):
		return "idempotency_conflict"
	}
	return "tool_error"
}
func (r *Runner) Run(ctx context.Context, p authn.Principal, req Request) (RunResult, error) {
	out := RunResult{}
	out.RunID, _ = control.RandomID()
	out.Status = "blocked"
	traceBytes := 0
	add := func(t Trace) error {
		t.RunID = out.RunID
		t.Step = out.Steps
		t.ModelCase = req.ModelCase
		if t.ErrorCode == "" {
			t.ErrorCode = "none"
		}
		raw, _ := json.Marshal(t)
		traceBytes += len(raw) + 1
		if traceBytes > 256*1024 {
			return errors.New("trace_limit")
		}
		out.Trace = append(out.Trace, t)
		return nil
	}
	fail := func(c string) (RunResult, error) {
		out.ErrorCode = c
		_ = add(Trace{Kind: "stop", Policy: "deny", ErrorCode: c})
		return out, errors.New(c)
	}
	if r.Model == nil || r.Registry == nil || r.Store == nil || p.ActorID == "" || !authn.ValidRole(p.Role) || req.Prompt == "" || len(req.Prompt) > 65536 || req.MaxSteps < 1 || req.MaxSteps > 6 {
		return fail("invalid_config")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request := providers.Request{Messages: []providers.Message{{Role: "user", Content: req.Prompt}}}
	names := []string{}
	for name := range r.Registry.tools {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		d := r.Registry.tools[name].desc
		request.Tools = append(request.Tools, providers.ToolSpec{Name: name, Description: name, InputSchema: d.InputSchema})
	}
	seen := map[string]bool{}
	for out.Steps < req.MaxSteps {
		if ctx.Err() != nil {
			return fail("deadline")
		}
		if out.ModelRequests >= 6 {
			return fail("model_limit")
		}
		out.Steps++
		out.ModelRequests++
		response, e := r.Model.Complete(ctx, request)
		if e != nil {
			if ctx.Err() != nil {
				return fail("deadline")
			}
			return fail("model_error")
		}
		if providers.ValidateResponse(response) != nil {
			return fail("invalid_response")
		}
		switch response.Kind {
		case "final", "refusal":
			out.Status = response.Kind
			out.Text = response.Text
			if e := add(Trace{Kind: response.Kind, Policy: "none"}); e != nil {
				return fail("trace_limit")
			}
			return out, nil
		}
		tc := response.ToolCall
		if seen[tc.ID] {
			return fail("duplicate_call_id")
		}
		seen[tc.ID] = true
		if out.ToolCalls >= 4 {
			return fail("tool_limit")
		}
		registered, args, hash, target, e := r.Registry.validate(tc.Name, tc.Arguments)
		if e != nil {
			c := "invalid_arguments"
			if _, ok := r.Registry.tools[tc.Name]; !ok {
				c = "unknown_tool"
			}
			_ = add(Trace{Kind: "tool_call", ToolName: tc.Name, Policy: "deny", ErrorCode: c})
			return fail(c)
		}
		d := registered.desc
		if d.Class == "write" {
			if !d.RequiresApproval || !policy.CanRequestApproval(p, policy.Tool(d.Name)) {
				return fail("denied")
			}
			id, e := control.RandomID()
			if e != nil {
				return fail("infrastructure")
			}
			key, e := control.RandomID()
			if e != nil {
				return fail("infrastructure")
			}
			pending := storage.Pending{ID: id, ActorID: p.ActorID, Tool: d.Name, ArgsHash: hash, Key: key, TargetID: target, Args: args}
			if r.Store.PutPending(ctx, pending) != nil {
				return fail("infrastructure")
			}
			out.Status = "pending"
			out.PendingID = id
			_ = add(Trace{Kind: "pending", ToolName: d.Name, ArgsHash: hash, Policy: "approval_required"})
			return out, nil
		}
		if !policy.CanInvoke(p, policy.Tool(d.Name)) {
			_ = add(Trace{Kind: "tool_call", ToolName: d.Name, ArgsHash: hash, Policy: "deny", ErrorCode: "denied"})
			return fail("denied")
		}
		key := req.OperationKey
		if key == "" {
			key, e = control.RandomID()
			if e != nil {
				return fail("infrastructure")
			}
		}
		action := storage.ActionRequest{ActorID: p.ActorID, Key: key, Tool: d.Name, ArgsHash: hash}
		saved, found, e := r.Store.LookupAction(ctx, action)
		if e != nil {
			return fail(code(e))
		}
		out.ToolCalls++
		started := r.now()
		toolctx, stop := context.WithTimeout(ctx, d.Timeout)
		var raw json.RawMessage
		errCode := "none"
		if found {
			raw = saved.JSON
		} else {
			raw, e = registered.tool.Execute(toolctx, p, args)
		}
		elapsed := r.now().Sub(started).Milliseconds()
		toolErr := toolctx.Err()
		stop()
		if toolErr != nil {
			return fail("deadline")
		}
		if e != nil {
			errCode = code(e)
			_ = add(Trace{Kind: "tool_call", ToolName: d.Name, ArgsHash: hash, Policy: "allow", ErrorCode: errCode, DurationMS: elapsed})
			if errCode == "artifact_too_large" || errCode == "denied" {
				return fail(errCode)
			}
			if errCode != "not_found" && errCode != "not_regular" {
				return fail("infrastructure")
			}
			raw, _ = json.Marshal(map[string]string{"error": errCode})
		}
		var value any
		if providers.DecodeOne(raw, &value, 65536) != nil {
			if len(raw) > d.MaxResult {
				return fail("result_too_large")
			}
			return fail("invalid_tool_result")
		}
		canonical, _ := json.Marshal(value)
		raw = canonical
		if len(raw) > d.MaxResult || out.ResultBytes+len(raw) > 256*1024 {
			return fail("result_too_large")
		}
		out.ResultBytes += len(raw)
		effect := ""
		if errCode == "none" && !found {
			saved, e = r.Store.ExecuteAction(ctx, action, func(context.Context, *sql.Tx) ([]byte, error) { return raw, nil })
			if e != nil {
				return fail(code(e))
			}
			raw = saved.JSON
		}
		if errCode == "none" {
			effect = key
			out.Results = append(out.Results, ResultRecord{Tool: d.Name, CallID: tc.ID, Key: key, JSON: append(json.RawMessage(nil), raw...), Replayed: saved.Replayed})
		}
		if e := add(Trace{Kind: "tool_result", ToolName: d.Name, ArgsHash: hash, Policy: "allow", EffectID: effect, ResultBytes: len(raw), DurationMS: elapsed, ErrorCode: errCode}); e != nil {
			return fail("trace_limit")
		}
		request.Messages = append(request.Messages, providers.Message{Role: "assistant", ToolCalls: []providers.ToolCall{*tc}}, providers.Message{Role: "tool", ToolCallID: tc.ID, Content: string(raw)})
	}
	return fail("step_limit")
}

type transactionTool interface {
	ApplyTx(context.Context, *sql.Tx, string, json.RawMessage) ([]byte, error)
}

func (r *Runner) Resume(ctx context.Context, p authn.Principal, pendingID, approvalID string) (storage.ActionResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if r.Store == nil || r.Registry == nil || approvalID == "" {
		return storage.ActionResult{}, control.ErrForbidden
	}
	pending, e := r.Store.GetPending(ctx, pendingID)
	if e != nil {
		return storage.ActionResult{}, e
	}
	if pending.ActorID != p.ActorID || !policy.CanRequestApproval(p, policy.Tool(pending.Tool)) {
		return storage.ActionResult{}, control.ErrForbidden
	}
	item, args, hash, _, e := r.Registry.validate(pending.Tool, pending.Args)
	if e != nil || hash != pending.ArgsHash || item.desc.Class != "write" {
		return storage.ActionResult{}, control.ErrForbidden
	}
	txTool, ok := item.tool.(transactionTool)
	if !ok {
		return storage.ActionResult{}, control.ErrForbidden
	}
	return r.Store.ExecuteAction(ctx, storage.ActionRequest{ActorID: p.ActorID, Key: pending.Key, Tool: pending.Tool, ArgsHash: hash, ApprovalID: approvalID}, func(ctx context.Context, tx *sql.Tx) ([]byte, error) {
		return txTool.ApplyTx(ctx, tx, pending.Key, args)
	})
}
