package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/control"
	"example.org/auguard/internal/events"
	"example.org/auguard/internal/policy"
	"example.org/auguard/internal/tools"
	"fmt"
	"github.com/mattn/go-sqlite3"
	"time"
)

type rowScanner interface{ Scan(...any) error }

func scanApproval(row rowScanner) (control.Approval, error) {
	var a control.Approval
	var confirmer sql.NullString
	var created, expires string
	err := row.Scan(&a.ID, &a.ActorID, &confirmer, &a.Tool, &a.TargetID, &a.ArgsHash, &a.Status, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return a, control.ErrNotFound
	}
	if err != nil {
		return a, err
	}
	a.ConfirmerID = confirmer.String
	a.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return control.Approval{}, err
	}
	a.ExpiresAt, err = time.Parse(time.RFC3339Nano, expires)
	return a, err
}

const approvalColumns = "id,actor_id,confirmer_id,tool_name,target_id,args_hash,status,created_at,expires_at"

func (s *Store) GetApproval(ctx context.Context, id string) (control.Approval, error) {
	return scanApproval(s.db.QueryRowContext(ctx, "SELECT "+approvalColumns+" FROM approvals WHERE id=?", id))
}
func (s *Store) approvalTx(ctx context.Context, tx *sql.Tx, id string) (control.Approval, error) {
	return scanApproval(tx.QueryRowContext(ctx, "SELECT "+approvalColumns+" FROM approvals WHERE id=?", id))
}
func validDigest(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}
func (s *Store) deny(ctx context.Context, request string, p authn.Principal, tool, id, target, hash string) {
	_ = s.RecordAudit(ctx, control.AuditEntry{RequestID: request, ActorID: p.ActorID, Role: string(p.Role), Tool: tool, TargetID: target, ApprovalID: id, Outcome: "denied", DetailsHash: hash})
}
func (s *Store) CreateApproval(ctx context.Context, request string, p authn.Principal, tool, target, hash string) (control.Approval, error) {
	if !policy.CanRequestApproval(p, policy.Tool(tool)) || !validDigest(hash) {
		s.deny(ctx, request, p, tool, "", target, hash)
		return control.Approval{}, control.ErrForbidden
	}
	if err := (events.Event{ID: target, Kind: "auth"}).Validate(); err != nil {
		return control.Approval{}, control.ErrForbidden
	}
	id, err := control.RandomID()
	if err != nil {
		return control.Approval{}, err
	}
	now := s.now().UTC()
	a := control.Approval{ID: id, ActorID: p.ActorID, Tool: tool, TargetID: target, ArgsHash: hash, Status: "pending", CreatedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Approval{}, err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "INSERT INTO approvals(id,actor_id,tool_name,target_id,args_hash,status,created_at,expires_at) VALUES(?,?,?,?,?,'pending',?,?)", id, p.ActorID, tool, target, hash, stamp(now), stamp(a.ExpiresAt))
	if err != nil {
		return control.Approval{}, err
	}
	if err = insertAudit(ctx, tx, control.AuditEntry{RequestID: request, ActorID: p.ActorID, Tool: tool, TargetID: id, Outcome: "requested", DetailsHash: hash, At: now}); err != nil {
		return control.Approval{}, err
	}
	if err = tx.Commit(); err != nil {
		return control.Approval{}, err
	}
	return a, nil
}
func (s *Store) markExpired(ctx context.Context, id string) {
	_, _ = s.db.ExecContext(ctx, "UPDATE approvals SET status='expired' WHERE id=? AND status IN ('pending','confirmed') AND expires_at<=?", id, stamp(s.now()))
}
func (s *Store) ConfirmApproval(ctx context.Context, request, id string, p authn.Principal) (control.Approval, error) {
	if !policy.CanConfirm(p) {
		s.deny(ctx, request, p, "confirm", id, "", "")
		return control.Approval{}, control.ErrForbidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Approval{}, err
	}
	defer tx.Rollback()
	a, err := s.approvalTx(ctx, tx, id)
	fail := func(cause error) (control.Approval, error) {
		_ = tx.Rollback()
		if errors.Is(cause, control.ErrExpired) {
			s.markExpired(ctx, id)
		}
		s.deny(ctx, request, p, "confirm", id, a.TargetID, a.ArgsHash)
		return control.Approval{}, cause
	}
	if err != nil {
		return fail(err)
	}
	if a.ActorID == p.ActorID {
		return fail(control.ErrForbidden)
	}
	if a.Status == "consumed" || a.Status == "cancelled" {
		return fail(control.ErrConflict)
	}
	if a.Status == "expired" || !s.now().Before(a.ExpiresAt) {
		return fail(control.ErrExpired)
	}
	if a.Status != "pending" {
		return fail(control.ErrConflict)
	}
	result, err := tx.ExecContext(ctx, "UPDATE approvals SET status='confirmed',confirmer_id=?,confirmed_at=? WHERE id=? AND actor_id<>? AND status='pending' AND expires_at>?", p.ActorID, stamp(s.now()), id, p.ActorID, stamp(s.now()))
	if err != nil {
		return fail(err)
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return fail(control.ErrConflict)
	}
	if err = insertAudit(ctx, tx, control.AuditEntry{RequestID: request, ActorID: p.ActorID, Tool: "confirm", TargetID: id, Outcome: "confirmed", DetailsHash: a.ArgsHash, At: s.now()}); err != nil {
		return fail(err)
	}
	if err = tx.Commit(); err != nil {
		return control.Approval{}, err
	}
	a.Status = "confirmed"
	a.ConfirmerID = p.ActorID
	return a, nil
}

type ActionRequest struct{ ActorID, Key, Tool, ArgsHash, ApprovalID string }
type ActionResult struct {
	JSON     []byte
	Replayed bool
}

func (s *Store) ExecuteAction(ctx context.Context, req ActionRequest, apply func(context.Context, *sql.Tx) ([]byte, error)) (ActionResult, error) {
	if req.ApprovalID == "" && (req.Tool == "read_artifact" || req.Tool == "hash_artifact") {
		return s.executeReadAction(ctx, req, apply)
	}
	return s.executeAction(ctx, "", req, apply)
}
func (s *Store) executeAction(ctx context.Context, request string, req ActionRequest, apply func(context.Context, *sql.Tx) ([]byte, error)) (ActionResult, error) {
	if req.ActorID == "" || req.Key == "" || len(req.Key) > 128 || req.Tool == "" || !validDigest(req.ArgsHash) || req.ApprovalID == "" || apply == nil {
		return ActionResult{}, control.ErrForbidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ActionResult{}, err
	}
	defer tx.Rollback()
	var oldTool, oldHash, oldResult string
	err = tx.QueryRowContext(ctx, "SELECT tool_name,args_hash,result_json FROM idempotency_keys WHERE actor_id=? AND key=?", req.ActorID, req.Key).Scan(&oldTool, &oldHash, &oldResult)
	if err == nil {
		if oldTool != req.Tool || oldHash != req.ArgsHash {
			_ = tx.Rollback()
			s.deny(ctx, request, authn.Principal{ActorID: req.ActorID, Role: authn.Operator}, req.Tool, req.ApprovalID, "", req.ArgsHash)
			return ActionResult{}, ErrIdempotencyConflict
		}
		return ActionResult{JSON: []byte(oldResult), Replayed: true}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ActionResult{}, err
	}
	a, err := s.approvalTx(ctx, tx, req.ApprovalID)
	fail := func(cause error) (ActionResult, error) {
		_ = tx.Rollback()
		if errors.Is(cause, control.ErrExpired) {
			s.markExpired(ctx, req.ApprovalID)
		}
		s.deny(ctx, request, authn.Principal{ActorID: req.ActorID, Role: authn.Operator}, req.Tool, req.ApprovalID, a.TargetID, req.ArgsHash)
		return ActionResult{}, cause
	}
	if err != nil {
		return fail(err)
	}
	if a.ActorID != req.ActorID || a.Tool != req.Tool || a.ArgsHash != req.ArgsHash || a.ConfirmerID == "" || a.ConfirmerID == req.ActorID {
		return fail(control.ErrForbidden)
	}
	if a.Status == "consumed" || a.Status == "cancelled" {
		return fail(control.ErrConflict)
	}
	if a.Status == "expired" || !s.now().Before(a.ExpiresAt) {
		return fail(control.ErrExpired)
	}
	if a.Status != "confirmed" {
		return fail(control.ErrForbidden)
	}
	result, err := tx.ExecContext(ctx, "UPDATE approvals SET status='consumed',consumed_at=? WHERE id=? AND actor_id=? AND tool_name=? AND target_id=? AND args_hash=? AND status='confirmed' AND expires_at>?", stamp(s.now()), a.ID, req.ActorID, req.Tool, a.TargetID, req.ArgsHash, stamp(s.now()))
	if err != nil {
		return fail(err)
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return fail(control.ErrConflict)
	}
	raw, err := apply(ctx, tx)
	if err != nil {
		return fail(err)
	}
	if len(raw) > 65536 || !json.Valid(raw) {
		return fail(errors.New("invalid action result"))
	}
	if err = insertAudit(ctx, tx, control.AuditEntry{RequestID: request, ActorID: req.ActorID, Tool: req.Tool, TargetID: a.TargetID, ApprovalID: a.ID, Outcome: "allowed", DetailsHash: req.ArgsHash, At: s.now()}); err != nil {
		return fail(err)
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO idempotency_keys(actor_id,key,tool_name,args_hash,state,result_json,created_at) VALUES(?,?,?,?,'complete',?,?)", req.ActorID, req.Key, req.Tool, req.ArgsHash, string(raw), stamp(s.now()))
	if err != nil {
		var sqliteErr sqlite3.Error
		if errors.As(err, &sqliteErr) && (sqliteErr.ExtendedCode == sqlite3.ErrConstraintPrimaryKey || sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique) {
			_ = tx.Rollback()
			var savedTool, savedHash, savedJSON string
			if readErr := s.db.QueryRowContext(ctx, "SELECT tool_name,args_hash,result_json FROM idempotency_keys WHERE actor_id=? AND key=?", req.ActorID, req.Key).Scan(&savedTool, &savedHash, &savedJSON); readErr != nil {
				return ActionResult{}, readErr
			}
			if savedTool != req.Tool || savedHash != req.ArgsHash {
				return ActionResult{}, ErrIdempotencyConflict
			}
			return ActionResult{JSON: []byte(savedJSON), Replayed: true}, nil
		}
		return fail(err)
	}
	if err = tx.Commit(); err != nil {
		return ActionResult{}, err
	}
	return ActionResult{JSON: append([]byte(nil), raw...)}, nil
}
func (s *Store) ConsumeApproval(ctx context.Context, request, id string, p authn.Principal, tool, target, hash, resolution string) (control.Review, error) {
	computed, err := tools.HashMarkReviewedArgs(tools.MarkReviewedArgs{EventID: target, ResolutionCode: resolution})
	if err != nil || computed != hash || p.Role != authn.Operator || tool != "mark_reviewed" {
		s.deny(ctx, request, p, tool, id, target, hash)
		return control.Review{}, control.ErrForbidden
	}
	key := control.ActionKey(ctx)
	if key == "" {
		random, err := control.RandomID()
		if err != nil {
			return control.Review{}, err
		}
		key = "single-" + random
	}
	req := ActionRequest{ActorID: p.ActorID, Key: key, Tool: tool, ArgsHash: hash, ApprovalID: id}
	result, err := s.executeAction(ctx, request, req, func(ctx context.Context, tx *sql.Tx) ([]byte, error) {
		a, err := s.approvalTx(ctx, tx, id)
		if err != nil || a.TargetID != target {
			return nil, control.ErrForbidden
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO review_actions(approval_id,event_id,actor_id,resolution_code,created_at) VALUES(?,?,?,?,?)", id, target, p.ActorID, resolution, stamp(s.now())); err != nil {
			return nil, err
		}
		return json.Marshal(control.Review{EventID: target, ActorID: p.ActorID, ResolutionCode: resolution, ApprovalID: id})
	})
	if err != nil {
		return control.Review{}, err
	}
	var review control.Review
	if err = json.Unmarshal(result.JSON, &review); err != nil {
		return control.Review{}, fmt.Errorf("invalid stored result: %w", err)
	}
	review.Replayed = result.Replayed
	return review, nil
}

var _ control.Backend = (*Store)(nil)
