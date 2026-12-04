package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"example.org/auguard/internal/control"
	"example.org/auguard/internal/events"
	"fmt"
	"github.com/mattn/go-sqlite3"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

//go:embed migrations/*.sql
var migrations embed.FS
var ErrDuplicateEvent = fmt.Errorf("duplicate event: %w", control.ErrConflict)
var ErrIdempotencyConflict = fmt.Errorf("idempotency conflict: %w", control.ErrConflict)

type Store struct {
	db  *sql.DB
	now func() time.Time
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z") }
func Open(ctx context.Context, path string) (*Store, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(absolute)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, errors.New("store directory unavailable")
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("store directory must be private")
	}
	if info, err := os.Lstat(absolute); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("store file must not be a symlink")
	}
	f, err := os.OpenFile(absolute, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, errors.New("store file unavailable")
	}
	info, err = f.Stat()
	f.Close()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("store file must be regular and private")
	}
	uri := url.URL{Scheme: "file", Path: absolute}
	q := url.Values{"_foreign_keys": {"on"}, "_busy_timeout": {"5000"}, "_txlock": {"immediate"}}
	uri.RawQuery = q.Encode()
	db, err := sql.Open("sqlite3", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Store{db: db, now: time.Now}
	if err = db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) Close() error                          { return s.db.Close() }
func (s *Store) Ping(ctx context.Context) error        { return s.db.PingContext(ctx) }
func (s *Store) PingContext(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY,applied_at TEXT NOT NULL)"); err != nil {
		return err
	}
	for _, name := range []string{"001_core.sql", "002_controls.sql", "003_agent.sql"} {
		version, _ := strconv.Atoi(name[:3])
		var count int
		if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version=?", version).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			continue
		}
		raw, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, string(raw)); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,applied_at) VALUES(?,?)", version, stamp(s.now())); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func validateDecision(e events.Event, d events.Decision) error {
	if err := e.Validate(); err != nil {
		return err
	}
	action, reason := "observe", "low_severity"
	if e.Severity >= 7 {
		action, reason = "review", "high_severity"
	}
	if d.EventID != e.ID || d.Action != action || d.Reason != reason {
		return errors.New("decision does not match event policy")
	}
	return nil
}
func (s *Store) RecordEvent(ctx context.Context, requestID, actorID string, e events.Event, d events.Decision) error {
	if err := validateDecision(e, d); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := stamp(s.now())
	if _, err = tx.ExecContext(ctx, "INSERT INTO events(id,kind,severity,message,artifact,created_at) VALUES(?,?,?,?,?,?)", e.ID, e.Kind, e.Severity, e.Message, e.Artifact, now); err != nil {
		var sqliteErr sqlite3.Error
		if errors.As(err, &sqliteErr) && (sqliteErr.ExtendedCode == sqlite3.ErrConstraintPrimaryKey || sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique) {
			return ErrDuplicateEvent
		}
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO decisions(event_id,action,reason,created_at) VALUES(?,?,?,?)", d.EventID, d.Action, d.Reason, now); err != nil {
		return err
	}
	if err = insertAudit(ctx, tx, control.AuditEntry{RequestID: requestID, ActorID: actorID, Tool: "ingest", TargetID: e.ID, Outcome: "allowed", At: s.now()}); err != nil {
		return err
	}
	return tx.Commit()
}
func insertAudit(ctx context.Context, tx *sql.Tx, a control.AuditEntry) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO audit(request_id,actor_id,action,target_id,outcome,details_hash,created_at) VALUES(?,?,?,?,?,?,?)", a.RequestID, a.ActorID, a.Tool, a.TargetID, a.Outcome, a.DetailsHash, stamp(a.At))
	return err
}
func (s *Store) RecordAudit(ctx context.Context, a control.AuditEntry) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	a.At = s.now()
	if err = insertAudit(ctx, tx, a); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) GetEvent(ctx context.Context, id string) (events.Event, error) {
	if err := (events.Event{ID: id, Kind: "auth"}).Validate(); err != nil {
		return events.Event{}, err
	}
	var e events.Event
	err := s.db.QueryRowContext(ctx, "SELECT id,kind,severity,message,COALESCE(artifact,'') FROM events WHERE id=?", id).Scan(&e.ID, &e.Kind, &e.Severity, &e.Message, &e.Artifact)
	if err != nil {
		return events.Event{}, err
	}
	if err = e.Validate(); err != nil {
		return events.Event{}, err
	}
	return e, nil
}
func (s *Store) GetDecision(ctx context.Context, id string) (events.Decision, error) {
	e, err := s.GetEvent(ctx, id)
	if err != nil {
		return events.Decision{}, err
	}
	var d events.Decision
	err = s.db.QueryRowContext(ctx, "SELECT event_id,action,reason FROM decisions WHERE event_id=?", id).Scan(&d.EventID, &d.Action, &d.Reason)
	if err != nil {
		return events.Decision{}, err
	}
	if err = validateDecision(e, d); err != nil {
		return events.Decision{}, err
	}
	return d, nil
}
func (s *Store) ListAudit(ctx context.Context, limit int) ([]control.AuditEntry, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("invalid audit limit")
	}
	rows, err := s.db.QueryContext(ctx, "SELECT request_id,actor_id,action,target_id,outcome,details_hash,created_at FROM audit ORDER BY seq LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var output []control.AuditEntry
	for rows.Next() {
		var a control.AuditEntry
		var when string
		if err = rows.Scan(&a.RequestID, &a.ActorID, &a.Tool, &a.TargetID, &a.Outcome, &a.DetailsHash, &when); err != nil {
			return nil, err
		}
		a.At, err = time.Parse(time.RFC3339Nano, when)
		if err != nil {
			return nil, err
		}
		output = append(output, a)
	}
	return output, rows.Err()
}

type Snapshot struct{ Events, Decisions, Audit, Reviews, Approvals, Idempotency int }

func (s *Store) Snapshot(ctx context.Context) (Snapshot, error) {
	var v Snapshot
	for _, item := range []struct {
		query string
		out   *int
	}{
		{"SELECT COUNT(*) FROM events", &v.Events}, {"SELECT COUNT(*) FROM decisions", &v.Decisions}, {"SELECT COUNT(*) FROM audit", &v.Audit}, {"SELECT COUNT(*) FROM review_actions", &v.Reviews}, {"SELECT COUNT(*) FROM approvals", &v.Approvals}, {"SELECT COUNT(*) FROM idempotency_keys", &v.Idempotency},
	} {
		if err := s.db.QueryRowContext(ctx, item.query).Scan(item.out); err != nil {
			return Snapshot{}, err
		}
	}
	return v, nil
}
