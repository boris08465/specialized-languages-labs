package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/control"
)

type Pending struct {
	ID, ActorID, Tool, ArgsHash, Key, TargetID string
	Args                                       json.RawMessage
}

func (s *Store) PutPending(ctx context.Context, p Pending) error {
	if p.ID == "" || p.ActorID == "" || p.Tool != "mark_reviewed" || !validDigest(p.ArgsHash) || len(p.Args) > 65536 || !json.Valid(p.Args) {
		return control.ErrForbidden
	}
	_, e := s.db.ExecContext(ctx, "INSERT INTO agent_pending(id,actor_id,tool_name,args_json,args_hash,operation_key,target_id) VALUES(?,?,?,?,?,?,?)", p.ID, p.ActorID, p.Tool, string(p.Args), p.ArgsHash, p.Key, p.TargetID)
	return e
}
func (s *Store) GetPending(ctx context.Context, id string) (Pending, error) {
	var p Pending
	var raw string
	e := s.db.QueryRowContext(ctx, "SELECT id,actor_id,tool_name,args_json,args_hash,operation_key,target_id FROM agent_pending WHERE id=?", id).Scan(&p.ID, &p.ActorID, &p.Tool, &raw, &p.ArgsHash, &p.Key, &p.TargetID)
	p.Args = json.RawMessage(raw)
	return p, e
}
func (s *Store) LookupAction(ctx context.Context, r ActionRequest) (ActionResult, bool, error) {
	var tool, hash, raw string
	e := s.db.QueryRowContext(ctx, "SELECT tool_name,args_hash,result_json FROM idempotency_keys WHERE actor_id=? AND key=?", r.ActorID, r.Key).Scan(&tool, &hash, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return ActionResult{}, false, nil
	}
	if e != nil {
		return ActionResult{}, false, e
	}
	if tool != r.Tool || hash != r.ArgsHash {
		return ActionResult{}, false, ErrIdempotencyConflict
	}
	return ActionResult{JSON: []byte(raw), Replayed: true}, true, nil
}
func (s *Store) executeReadAction(ctx context.Context, r ActionRequest, apply func(context.Context, *sql.Tx) ([]byte, error)) (ActionResult, error) {
	if r.ActorID == "" || r.Key == "" || len(r.Key) > 128 || !validDigest(r.ArgsHash) || apply == nil {
		return ActionResult{}, control.ErrForbidden
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return ActionResult{}, e
	}
	defer tx.Rollback()
	var tool, hash, raw string
	e = tx.QueryRowContext(ctx, "SELECT tool_name,args_hash,result_json FROM idempotency_keys WHERE actor_id=? AND key=?", r.ActorID, r.Key).Scan(&tool, &hash, &raw)
	if e == nil {
		if tool != r.Tool || hash != r.ArgsHash {
			return ActionResult{}, ErrIdempotencyConflict
		}
		return ActionResult{JSON: []byte(raw), Replayed: true}, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return ActionResult{}, e
	}
	result, e := apply(ctx, tx)
	if e != nil {
		return ActionResult{}, e
	}
	if len(result) > 65536 || !json.Valid(result) {
		return ActionResult{}, errors.New("invalid read result")
	}
	if e = insertAudit(ctx, tx, control.AuditEntry{RequestID: r.Key, ActorID: r.ActorID, Tool: r.Tool, Outcome: "allowed", DetailsHash: r.ArgsHash, At: s.now()}); e != nil {
		return ActionResult{}, e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO idempotency_keys(actor_id,key,tool_name,args_hash,state,result_json,created_at) VALUES(?,?,?,?,'complete',?,?)", r.ActorID, r.Key, r.Tool, r.ArgsHash, string(result), stamp(s.now()))
	if e != nil {
		return ActionResult{}, e
	}
	if e = tx.Commit(); e != nil {
		return ActionResult{}, e
	}
	return ActionResult{JSON: append([]byte(nil), result...)}, nil
}
func (s *Store) AgentEffects(ctx context.Context) (int, error) {
	var n int
	e := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_effects").Scan(&n)
	return n, e
}
