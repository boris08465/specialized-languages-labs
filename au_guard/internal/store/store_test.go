package store

import (
	"context"
	"database/sql"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/control"
	"example.org/auguard/internal/events"
	"example.org/auguard/internal/pipeline"
	"example.org/auguard/internal/tools"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func testStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "private", "state ?&.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}
func recordFixture(t *testing.T, s *Store, id string) {
	t.Helper()
	e := events.Event{ID: id, Kind: "auth", Severity: 3, Message: "x'); DROP TABLE audit;--"}
	d, err := (pipeline.RuleHandler{}).Handle(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordEvent(context.Background(), "request", "operator", e, d); err != nil {
		t.Fatal(err)
	}
}
func TestStoreSQLPayloadDuplicateAndRestart(t *testing.T) {
	s, path := testStore(t)
	recordFixture(t, s, "evt-sql-01")
	snapshot, err := s.Snapshot(context.Background())
	if err != nil || snapshot.Events != 1 || snapshot.Decisions != 1 || snapshot.Audit != 1 {
		t.Fatalf("%+v %v", snapshot, err)
	}
	e, err := s.GetEvent(context.Background(), "evt-sql-01")
	if err != nil || e.Message != "x'); DROP TABLE audit;--" {
		t.Fatal("message was interpreted instead of stored")
	}
	d, err := s.GetDecision(context.Background(), e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordEvent(context.Background(), "repeat", "operator", e, d); !errors.Is(err, ErrDuplicateEvent) {
		t.Fatal("duplicate event not rejected", err)
	}
	s.Close()
	reopened, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.GetDecision(context.Background(), e.ID)
	if err != nil || got != d {
		t.Fatal("restart lost decision", err)
	}
	var versions int
	if err = reopened.db.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&versions); err != nil || versions != 3 {
		t.Fatal("migrations reapplied")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("database permissions broad")
	}
	t.Logf("SQL payload stored as value; event/decision/audit=1/1/1; restart preserved decision; migrations=%d mode=%04o", versions, info.Mode().Perm())
}
func TestEventAndAuditRollbackTogether(t *testing.T) {
	s, _ := testStore(t)
	if _, err := s.db.Exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'synthetic audit failure'); END"); err != nil {
		t.Fatal(err)
	}
	e := events.Event{ID: "rollback", Kind: "auth", Severity: 2}
	d, _ := (pipeline.RuleHandler{}).Handle(context.Background(), e)
	if err := s.RecordEvent(context.Background(), "req", "actor", e, d); err == nil {
		t.Fatal("audit failure ignored")
	}
	if _, err := s.db.Exec("DROP TRIGGER fail_audit"); err != nil {
		t.Fatal(err)
	}
	v, err := s.Snapshot(context.Background())
	if err != nil || v.Events != 0 || v.Decisions != 0 || v.Audit != 0 {
		t.Fatalf("partial state after rollback: %+v %v", v, err)
	}
	t.Log("forced audit failure: events=0 decisions=0 audit=0 after rollback")
}
func TestStoreForeignKeysAndPolicy(t *testing.T) {
	s, _ := testStore(t)
	var fk, busy int
	s.db.QueryRow("PRAGMA foreign_keys").Scan(&fk)
	s.db.QueryRow("PRAGMA busy_timeout").Scan(&busy)
	if fk != 1 || busy != 5000 {
		t.Fatalf("foreign_keys=%d busy_timeout=%d", fk, busy)
	}
	if _, err := s.db.Exec("INSERT INTO decisions(event_id,action,reason,created_at) VALUES(?,?,?,?)", "missing", "observe", "low_severity", stamp(s.now())); err == nil {
		t.Fatal("foreign key disabled")
	}
	e := events.Event{ID: "bad", Kind: "auth", Severity: 2}
	if err := s.RecordEvent(context.Background(), "req", "actor", e, events.Decision{EventID: "other", Action: "review", Reason: "high_severity"}); err == nil {
		t.Fatal("mismatched decision accepted")
	}
	t.Log("foreign_keys=1 busy_timeout=5000; missing event reference and mismatched decision denied")
}
func approvedStore(t *testing.T) (*Store, string, control.Approval, string) {
	t.Helper()
	s, path := testStore(t)
	recordFixture(t, s, "evt-007")
	hash, err := tools.HashMarkReviewedArgs(tools.MarkReviewedArgs{EventID: "evt-007", ResolutionCode: "investigated"})
	if err != nil {
		t.Fatal(err)
	}
	p := authn.Principal{ActorID: "operator", Role: authn.Operator}
	a, err := s.CreateApproval(context.Background(), "req", p, "mark_reviewed", "evt-007", hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ConfirmApproval(context.Background(), "req", a.ID, authn.Principal{ActorID: "admin", Role: authn.Administrator}); err != nil {
		t.Fatal(err)
	}
	return s, path, a, hash
}
func TestStoreDurableApprovalAndIdempotency(t *testing.T) {
	s, path, a, hash := approvedStore(t)
	s.Close()
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	loaded, err := s.GetApproval(context.Background(), a.ID)
	if err != nil || loaded.Status != "confirmed" || loaded.ConfirmerID != "admin" {
		t.Fatal("approval not durable", err)
	}
	var calls atomic.Int64
	req := ActionRequest{ActorID: "operator", Key: "one-key", Tool: "mark_reviewed", ArgsHash: hash, ApprovalID: a.ID}
	expected := []byte(`{ "saved": true }`)
	apply := func(ctx context.Context, tx *sql.Tx) ([]byte, error) {
		calls.Add(1)
		_, err := tx.ExecContext(ctx, "INSERT INTO review_actions(approval_id,event_id,actor_id,resolution_code,created_at) VALUES(?,?,?,?,?)", a.ID, "evt-007", "operator", "investigated", stamp(s.now()))
		return expected, err
	}
	var wg sync.WaitGroup
	results := make(chan ActionResult, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := s.ExecuteAction(context.Background(), req, apply)
			results <- r
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	replays := 0
	for result := range results {
		if string(result.JSON) != string(expected) {
			t.Fatal("saved JSON bytes changed")
		}
		if result.Replayed {
			replays++
		}
	}
	if calls.Load() != 1 || replays != 1 {
		t.Fatalf("apply=%d replay=%d", calls.Load(), replays)
	}
	s.Close()
	s, err = Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	replay, err := s.ExecuteAction(context.Background(), req, func(context.Context, *sql.Tx) ([]byte, error) {
		t.Fatal("apply repeated after restart")
		return nil, nil
	})
	if err != nil || !replay.Replayed || string(replay.JSON) != string(expected) {
		t.Fatal("durable replay failed", err)
	}
	req.ArgsHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err = s.ExecuteAction(context.Background(), req, apply); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatal("changed hash replay accepted", err)
	}
	req.ArgsHash = hash
	req.Tool = "hash_artifact"
	if _, err = s.ExecuteAction(context.Background(), req, apply); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatal("changed tool replay accepted", err)
	}
	v, err := s.Snapshot(context.Background())
	if err != nil || v.Reviews != 1 || v.Idempotency != 1 {
		t.Fatalf("duplicate effect: %+v %v", v, err)
	}
	t.Log("confirmed approval survived restart; two concurrent keys: apply=1, replay=1; exact JSON replay survives second restart; changed tool/hash denied")
}
func TestStoreActionRollback(t *testing.T) {
	s, _, a, hash := approvedStore(t)
	ctx := context.Background()
	if _, err := s.db.Exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'synthetic action audit failure'); END"); err != nil {
		t.Fatal(err)
	}
	_, err := s.ConsumeApproval(control.WithActionKey(ctx, "retry-key"), "req", a.ID, authn.Principal{ActorID: "operator", Role: authn.Operator}, "mark_reviewed", "evt-007", hash, "investigated")
	if err == nil {
		t.Fatal("action audit failure ignored")
	}
	s.db.Exec("DROP TRIGGER fail_audit")
	loaded, err := s.GetApproval(ctx, a.ID)
	if err != nil || loaded.Status != "confirmed" {
		t.Fatal("rollback consumed approval")
	}
	v, err := s.Snapshot(ctx)
	if err != nil || v.Reviews != 0 || v.Idempotency != 0 {
		t.Fatal("rollback retained effect or idempotency")
	}
	if _, err = s.ConsumeApproval(control.WithActionKey(ctx, "retry-key"), "req", a.ID, authn.Principal{ActorID: "operator", Role: authn.Operator}, "mark_reviewed", "evt-007", hash, "investigated"); err != nil {
		t.Fatal(err)
	}
	t.Log("audit trigger rolled back approval consumption, review and idempotency; retry succeeded")
}
