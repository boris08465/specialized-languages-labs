package mcpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/agent"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/control"
	storage "example.org/auguard/internal/store"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"log/slog"
)

type ReadInput struct {
	Path string `json:"path" jsonschema:"relative path below artifact root"`
}
type ReadOutput struct {
	Content string `json:"content" jsonschema:"UTF-8 bounded content"`
}
type HashOutput struct {
	SHA256 string `json:"sha256"`
}

func NewServer(reg *agent.Registry, db *storage.Store, p authn.Principal, logger *slog.Logger) (*mcp.Server, error) {
	if reg == nil || db == nil || p.ActorID == "" || !authn.ValidRole(p.Role) || logger == nil {
		return nil, errors.New("invalid bootstrap")
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "au-guard", Version: "0.16.0"}, nil)
	invoke := func(ctx context.Context, name string, in ReadInput) (json.RawMessage, error) {
		id, e := control.RandomID()
		if e != nil {
			return nil, errors.New("request failed")
		}
		args, _ := json.Marshal(in)
		raw, hash, e := reg.InvokeRead(ctx, p, name, args)
		outcome := "success"
		if e != nil {
			outcome = "denied"
		}
		if auditErr := db.RecordAudit(ctx, control.AuditEntry{RequestID: id, ActorID: p.ActorID, Role: string(p.Role), Tool: name, Outcome: outcome, DetailsHash: hash}); auditErr != nil {
			return nil, errors.New("audit unavailable")
		}
		logger.Info("mcp_tool", "request_id", id, "actor_id", p.ActorID, "tool", name, "outcome", outcome)
		if e != nil {
			return nil, errors.New("tool denied")
		}
		return raw, nil
	}
	var schema map[string]any
	_ = json.Unmarshal([]byte(agent.PathSchema), &schema)
	mcp.AddTool(s, &mcp.Tool{Name: "read_artifact", Description: "Read one bounded artifact", InputSchema: schema}, func(ctx context.Context, _ *mcp.CallToolRequest, in ReadInput) (*mcp.CallToolResult, ReadOutput, error) {
		raw, e := invoke(ctx, "read_artifact", in)
		if e != nil {
			return nil, ReadOutput{}, e
		}
		var out ReadOutput
		if json.Unmarshal(raw, &out) != nil {
			return nil, out, errors.New("invalid result")
		}
		return nil, out, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "hash_artifact", Description: "Hash one bounded artifact", InputSchema: schema}, func(ctx context.Context, _ *mcp.CallToolRequest, in ReadInput) (*mcp.CallToolResult, HashOutput, error) {
		raw, e := invoke(ctx, "hash_artifact", in)
		if e != nil {
			return nil, HashOutput{}, e
		}
		var out HashOutput
		if json.Unmarshal(raw, &out) != nil {
			return nil, out, errors.New("invalid result")
		}
		return nil, out, nil
	})
	s.AddResource(&mcp.Resource{URI: "guard://policy", Name: "Read policy", MIMEType: "text/plain"}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if req.Params.URI != "guard://policy" {
			return nil, mcp.ResourceNotFoundError(req.Params.URI)
		}
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "guard://policy", MIMEType: "text/plain", Text: fmt.Sprintf("%s/%s; read_artifact + hash_artifact; maximum 65536 bytes; no write/network tools", p.ActorID, p.Role)}}}, nil
	})
	return s, nil
}
