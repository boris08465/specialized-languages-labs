package httpapi

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/control"
	"example.org/auguard/internal/policy"
	"example.org/auguard/internal/tools"
	"io"
	"mime"
	"net/http"
	"strings"
)

func validApprovalID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}
func decodeRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || ct != "application/json" {
		WriteProblem(w, 415, "json_required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			WriteProblem(w, 413, "body_too_large")
		} else {
			WriteProblem(w, 400, "bad_json")
		}
		return false
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			WriteProblem(w, 413, "body_too_large")
		} else {
			WriteProblem(w, 400, "one_value_required")
		}
		return false
	}
	return true
}
func (s *Server) logTool(r *http.Request, p authn.Principal, tool, outcome, id string) {
	if s.Logger != nil {
		s.Logger.Info("tool", "request_id", RequestID(r.Context()), "actor_id", p.ActorID, "role", p.Role, "tool", tool, "outcome", outcome, "approval_id", id)
	}
}
func (s *Server) auditTool(r *http.Request, p authn.Principal, tool, outcome, id string) error {
	s.logTool(r, p, tool, outcome, id)
	if s.Controls != nil {
		return s.Controls.RecordAudit(r.Context(), control.AuditEntry{RequestID: RequestID(r.Context()), ActorID: p.ActorID, Role: string(p.Role), Tool: tool, Outcome: outcome, ApprovalID: id})
	}
	return nil
}
func principal(w http.ResponseWriter, r *http.Request) (authn.Principal, bool) {
	p, ok := authn.FromContext(r.Context())
	if !ok {
		WriteProblem(w, 401, "unauthenticated")
	}
	return p, ok
}
func controlError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, control.ErrForbidden):
		WriteProblem(w, 403, "forbidden")
	case errors.Is(err, control.ErrExpired):
		WriteProblem(w, 410, "approval_expired")
	case errors.Is(err, control.ErrConflict):
		WriteProblem(w, 409, "conflict")
	case errors.Is(err, control.ErrNotFound):
		WriteProblem(w, 404, "not_found")
	default:
		WriteProblem(w, 500, "operation_failed")
	}
}

func (s *Server) readTool(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	p, ok := principal(w, r)
	if !ok {
		return
	}
	tool := policy.ReadArtifact
	if r.URL.Path == "/v1/tools/hash_artifact" {
		tool = policy.HashArtifact
	}
	if !policy.CanInvoke(p, tool) {
		_ = s.auditTool(r, p, string(tool), "denied", "")
		WriteProblem(w, 403, "forbidden")
		return
	}
	var args struct {
		Path string `json:"path"`
	}
	if !decodeRequest(w, r, &args) {
		_ = s.auditTool(r, p, string(tool), "denied", "")
		return
	}
	var value any
	var err error
	if tool == policy.ReadArtifact {
		if s.Reader == nil {
			WriteProblem(w, 503, "tool_unavailable")
			return
		}
		var data []byte
		data, err = s.Reader.Read(r.Context(), args.Path)
		value = struct {
			Path  string `json:"path"`
			Bytes []byte `json:"bytes"`
			Size  int    `json:"size"`
		}{args.Path, data, len(data)}
	} else {
		if s.Hasher == nil {
			WriteProblem(w, 503, "tool_unavailable")
			return
		}
		value, err = s.Hasher.Run(r.Context(), args.Path)
	}
	if err != nil {
		_ = s.auditTool(r, p, string(tool), "denied", "")
		WriteProblem(w, 422, "tool_failed")
		return
	}
	if s.auditTool(r, p, string(tool), "allowed", "") != nil {
		WriteProblem(w, 500, "audit_failed")
		return
	}
	writeJSON(w, 200, value)
}
func (s *Server) createApproval(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	p, ok := principal(w, r)
	if !ok {
		return
	}
	if s.Controls == nil {
		WriteProblem(w, 503, "controls_unavailable")
		return
	}
	var body struct {
		Tool      string          `json:"tool"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if !decodeRequest(w, r, &body) {
		return
	}
	if body.Tool != string(policy.MarkReviewed) {
		WriteProblem(w, 422, "unknown_approval_tool")
		return
	}
	args, hash, err := tools.DecodeMarkReviewed(body.Arguments)
	if err != nil {
		WriteProblem(w, 400, "bad_arguments")
		return
	}
	approval, err := s.Controls.CreateApproval(r.Context(), RequestID(r.Context()), p, body.Tool, args.EventID, hash)
	if err != nil {
		controlError(w, err)
		return
	}
	s.logTool(r, p, body.Tool, "requested", approval.ID)
	writeJSON(w, 201, approval)
}
func (s *Server) approvalAction(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	p, ok := principal(w, r)
	if !ok {
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/approvals/"), "/")
	if len(parts) != 2 || !validApprovalID(parts[0]) || parts[1] != "confirm" {
		WriteProblem(w, 404, "not_found")
		return
	}
	if !policy.CanConfirm(p) {
		_ = s.auditTool(r, p, "confirm", "denied", parts[0])
		WriteProblem(w, 403, "forbidden")
		return
	}
	var empty struct{}
	if !decodeRequest(w, r, &empty) {
		return
	}
	if s.Controls == nil {
		WriteProblem(w, 503, "controls_unavailable")
		return
	}
	approval, err := s.Controls.ConfirmApproval(r.Context(), RequestID(r.Context()), parts[0], p)
	if err != nil {
		controlError(w, err)
		return
	}
	s.logTool(r, p, "confirm", "confirmed", approval.ID)
	writeJSON(w, 200, approval)
}
func (s *Server) markReviewed(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	p, ok := principal(w, r)
	if !ok {
		return
	}
	var body struct {
		ApprovalID string          `json:"approval_id"`
		Arguments  json.RawMessage `json:"arguments"`
	}
	if !decodeRequest(w, r, &body) {
		return
	}
	if !validApprovalID(body.ApprovalID) {
		_ = s.auditTool(r, p, "mark_reviewed", "denied", "")
		WriteProblem(w, 403, "approval_required")
		return
	}
	args, hash, err := tools.DecodeMarkReviewed(body.Arguments)
	if err != nil {
		WriteProblem(w, 400, "bad_arguments")
		return
	}
	if s.Controls == nil {
		WriteProblem(w, 503, "controls_unavailable")
		return
	}
	callCtx := r.Context()
	if key := r.Header.Get("Idempotency-Key"); key != "" {
		if len(key) > 128 || strings.ContainsAny(key, "\r\n\x00") {
			WriteProblem(w, 400, "bad_idempotency_key")
			return
		}
		callCtx = control.WithActionKey(callCtx, key)
	}
	review, err := s.Controls.ConsumeApproval(callCtx, RequestID(r.Context()), body.ApprovalID, p, "mark_reviewed", args.EventID, hash, args.ResolutionCode)
	if err != nil {
		controlError(w, err)
		return
	}
	if review.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	s.logTool(r, p, "mark_reviewed", "allowed", body.ApprovalID)
	writeJSON(w, 200, review)
}
