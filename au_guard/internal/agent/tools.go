package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/policy"
	"example.org/auguard/internal/providers"
	"example.org/auguard/internal/tools"
	"time"
	"unicode/utf8"
)

const PathSchema = `{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}`
const ReviewSchema = `{"type":"object","properties":{"event_id":{"type":"string"},"resolution_code":{"type":"string","enum":["investigated","false_positive","follow_up"]}},"required":["event_id","resolution_code"],"additionalProperties":false}`

type PathArgs struct {
	Path string `json:"path"`
}
type ArtifactTool struct {
	Name   string
	Reader *tools.ArtifactReader
	Hasher *tools.HashArtifact
}

func (t ArtifactTool) Descriptor() ToolDescriptor {
	class := "read"
	if t.Name == "hash_artifact" {
		class = "process"
	}
	return ToolDescriptor{Name: t.Name, Class: class, InputSchema: json.RawMessage(PathSchema), Timeout: 2 * time.Second, MaxResult: 65536, Idempotent: true}
}
func (t ArtifactTool) Canonicalize(raw json.RawMessage) (json.RawMessage, string, string, error) {
	var a PathArgs
	if providers.DecodeOne(raw, &a, 65536) != nil || tools.ValidateArtifactPath(a.Path) != nil {
		return nil, "", "", errors.New("invalid_arguments")
	}
	b, _ := json.Marshal(a)
	return b, CanonicalHash(t.Name, b), a.Path, nil
}
func (t ArtifactTool) Execute(ctx context.Context, p authn.Principal, raw json.RawMessage) (json.RawMessage, error) {
	if !policy.CanInvoke(p, policy.Tool(t.Name)) {
		return nil, errors.New("denied")
	}
	b, _, _, e := t.Canonicalize(raw)
	if e != nil {
		return nil, e
	}
	var a PathArgs
	_ = json.Unmarshal(b, &a)
	if t.Name == "hash_artifact" {
		v, e := t.Hasher.Run(ctx, a.Path)
		if e != nil {
			return nil, e
		}
		return json.Marshal(struct {
			SHA256 string `json:"sha256"`
		}{v.SHA256})
	}
	v, e := t.Reader.Read(ctx, a.Path)
	if e != nil {
		return nil, e
	}
	if !utf8.Valid(v) {
		return nil, errors.New("invalid UTF-8 artifact")
	}
	return json.Marshal(struct {
		Content string `json:"content"`
	}{string(v)})
}

type ReviewTool struct{}

func (ReviewTool) Descriptor() ToolDescriptor {
	return ToolDescriptor{Name: "mark_reviewed", Class: "write", InputSchema: json.RawMessage(ReviewSchema), Timeout: time.Second, MaxResult: 4096, Idempotent: true, RequiresApproval: true}
}
func (ReviewTool) Canonicalize(raw json.RawMessage) (json.RawMessage, string, string, error) {
	a, h, e := tools.DecodeMarkReviewed(raw)
	if e != nil {
		return nil, "", "", errors.New("invalid_arguments")
	}
	b, _ := json.Marshal(a)
	return b, h, a.EventID, nil
}
func (ReviewTool) Execute(context.Context, authn.Principal, json.RawMessage) (json.RawMessage, error) {
	return nil, errors.New("approval_required")
}

// ApplyTx changes only this SQLite transaction; it has no external side effects.
func (ReviewTool) ApplyTx(ctx context.Context, tx *sql.Tx, key string, raw json.RawMessage) ([]byte, error) {
	a, _, e := tools.DecodeMarkReviewed(raw)
	if e != nil {
		return nil, e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO agent_effects(operation_key,target_id,resolution_code) VALUES(?,?,?)", key, a.EventID, a.ResolutionCode)
	if e != nil {
		return nil, e
	}
	return json.Marshal(struct {
		EventID    string `json:"event_id"`
		Resolution string `json:"resolution_code"`
	}{a.EventID, a.ResolutionCode})
}
func DefaultRegistry(reader *tools.ArtifactReader, hasher *tools.HashArtifact) (*Registry, error) {
	r := NewRegistry()
	for _, t := range []Tool{ArtifactTool{Name: "read_artifact", Reader: reader}, ArtifactTool{Name: "hash_artifact", Reader: reader, Hasher: hasher}, ReviewTool{}} {
		if e := r.Register(t); e != nil {
			return nil, e
		}
	}
	return r, nil
}
