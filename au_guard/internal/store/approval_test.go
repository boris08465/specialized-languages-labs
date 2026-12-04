package store

import (
	"context"
	"database/sql"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/tools"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestApprovalCannotChangeArguments(t *testing.T) {
	for _, change := range []string{"actor_id", "tool_name", "event_id", "resolution_code", "args_hash", "ttl"} {
		t.Run(change, func(t *testing.T) {
			s, _, a, hash := approvedStore(t)
			actor := authn.Principal{ActorID: "operator", Role: authn.Operator}
			tool, target, resolution := "mark_reviewed", "evt-007", "investigated"
			switch change {
			case "actor_id":
				actor.ActorID = "other"
			case "tool_name":
				tool = "hash_artifact"
			case "event_id":
				target = "evt-008"
			case "resolution_code":
				resolution = "false_positive"
			case "args_hash":
				hash = strings.Repeat("a", 64)
			case "ttl":
				future := s.now().Add(3 * time.Minute)
				s.now = func() time.Time { return future }
			}
			if _, err := s.ConsumeApproval(context.Background(), "req", a.ID, actor, tool, target, hash, resolution); err == nil {
				t.Fatal("changed binding accepted")
			}
			loaded, err := s.GetApproval(context.Background(), a.ID)
			if err != nil || loaded.Status == "consumed" {
				t.Fatal("denied call consumed approval")
			}
			state, err := s.Snapshot(context.Background())
			if err != nil || state.Reviews != 0 || state.Idempotency != 0 {
				t.Fatal("denied call created effect")
			}
			audit, err := s.ListAudit(context.Background(), 100)
			if err != nil || len(audit) == 0 || audit[len(audit)-1].Outcome != "denied" {
				t.Fatal("denial audit missing")
			}
			t.Logf("changed=%s denied; approval=%s effects=0 idempotency=0", change, loaded.Status)
		})
	}
}

func TestIdempotencyRejectsChangedPayload(t *testing.T) {
	s, _, a, hash := approvedStore(t)
	ctx := context.Background()
	if _, err := s.db.Exec("CREATE TABLE side_effects(id TEXT PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	req := ActionRequest{ActorID: "operator", Key: "regression-key", Tool: "mark_reviewed", ArgsHash: hash, ApprovalID: a.ID}
	cause := errors.New("synthetic apply failure")
	_, err := s.ExecuteAction(ctx, req, func(ctx context.Context, tx *sql.Tx) ([]byte, error) {
		if _, err := tx.ExecContext(ctx, "INSERT INTO side_effects(id) VALUES(?)", "one"); err != nil {
			return nil, err
		}
		return nil, cause
	})
	if !errors.Is(err, cause) {
		t.Fatal(err)
	}
	var count int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM side_effects").Scan(&count); err != nil || count != 0 {
		t.Fatal("apply failure left effect")
	}
	loaded, err := s.GetApproval(ctx, a.ID)
	if err != nil || loaded.Status != "confirmed" {
		t.Fatal("apply failure consumed approval")
	}
	state, err := s.Snapshot(ctx)
	if err != nil || state.Idempotency != 0 {
		t.Fatal("failed request stored key")
	}
	var calls atomic.Int64
	expected := []byte(`{"result":"one"}`)
	apply := func(ctx context.Context, tx *sql.Tx) ([]byte, error) {
		calls.Add(1)
		_, err := tx.ExecContext(ctx, "INSERT INTO side_effects(id) VALUES(?)", "one")
		return expected, err
	}
	first, err := s.ExecuteAction(ctx, req, apply)
	if err != nil || first.Replayed {
		t.Fatal(err)
	}
	altered := req
	altered.ArgsHash = strings.Repeat("f", 64)
	if _, err = s.ExecuteAction(ctx, altered, apply); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatal("changed payload replay accepted", err)
	}
	replay, err := s.ExecuteAction(ctx, req, apply)
	if err != nil || !replay.Replayed || string(replay.JSON) != string(expected) || calls.Load() != 1 {
		t.Fatal("replay invoked apply or changed bytes", err)
	}
	s.db.QueryRow("SELECT COUNT(*) FROM side_effects").Scan(&count)
	if count != 1 {
		t.Fatal("wrong SQL effect count")
	}
	t.Log("apply error: effect/key/consumption rolled back; retry effect=1; changed payload denied; exact replay without second apply")
}

func TestIdempotencyConcurrentApplyOnce(t *testing.T) {
	s, _, a, hash := approvedStore(t)
	ctx := context.Background()
	if _, err := s.db.Exec("CREATE TABLE side_effects(id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	req := ActionRequest{ActorID: "operator", Key: "parallel-key", Tool: "mark_reviewed", ArgsHash: hash, ApprovalID: a.ID}
	var calls atomic.Int64
	start := make(chan struct{})
	done := make(chan error, 10)
	var wg sync.WaitGroup
	apply := func(ctx context.Context, tx *sql.Tx) ([]byte, error) {
		calls.Add(1)
		_, err := tx.ExecContext(ctx, "INSERT INTO side_effects(id) VALUES(?)", 1)
		return []byte(`{"ok":true}`), err
	}
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; _, err := s.ExecuteAction(ctx, req, apply); done <- err }()
	}
	close(start)
	wg.Wait()
	close(done)
	for err := range done {
		if err != nil {
			t.Fatal(err)
		}
	}
	var count int
	s.db.QueryRow("SELECT COUNT(*) FROM side_effects").Scan(&count)
	if calls.Load() != 1 || count != 1 {
		t.Fatalf("apply=%d effects=%d", calls.Load(), count)
	}
	t.Log("10 concurrent identical keys: apply=1 SQL effects=1")
}

func TestCanonicalMarkHashBindsSemanticArguments(t *testing.T) {
	args := tools.MarkReviewedArgs{EventID: "evt-007", ResolutionCode: "investigated"}
	a, err := tools.HashMarkReviewedArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	args.ResolutionCode = "follow_up"
	b, err := tools.HashMarkReviewedArgs(args)
	if err != nil || a == b {
		t.Fatal("semantic argument change retained hash")
	}
}
