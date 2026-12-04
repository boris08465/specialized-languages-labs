package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/policy"
	"example.org/auguard/internal/tools"
	"sync"
	"time"
)

var (
	ErrForbidden = errors.New("forbidden")
	ErrConflict  = errors.New("conflict")
	ErrExpired   = errors.New("expired")
	ErrNotFound  = errors.New("not found")
)

type Approval struct {
	ID          string    `json:"id"`
	ActorID     string    `json:"actor_id"`
	ConfirmerID string    `json:"confirmer_id,omitempty"`
	Tool        string    `json:"tool"`
	TargetID    string    `json:"target_id"`
	ArgsHash    string    `json:"digest"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}
type Review struct {
	EventID        string `json:"event_id"`
	ActorID        string `json:"actor_id"`
	ResolutionCode string `json:"resolution_code"`
	ApprovalID     string `json:"approval_id"`
	Replayed       bool   `json:"-"`
}
type actionKey struct{}

func WithActionKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, actionKey{}, key)
}
func ActionKey(ctx context.Context) string { key, _ := ctx.Value(actionKey{}).(string); return key }

type AuditEntry struct {
	RequestID, ActorID, Role, Tool, Outcome, ApprovalID, TargetID, DetailsHash string
	At                                                                         time.Time
}
type Backend interface {
	CreateApproval(context.Context, string, authn.Principal, string, string, string) (Approval, error)
	ConfirmApproval(context.Context, string, string, authn.Principal) (Approval, error)
	ConsumeApproval(context.Context, string, string, authn.Principal, string, string, string, string) (Review, error)
	RecordAudit(context.Context, AuditEntry) error
}
type Memory struct {
	mu        sync.Mutex
	approvals map[string]Approval
	reviews   []Review
	audit     []AuditEntry
	now       func() time.Time
}

func NewMemory() *Memory { return &Memory{approvals: map[string]Approval{}, now: time.Now} }
func RandomID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
func (m *Memory) RecordAudit(ctx context.Context, entry AuditEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entry.At = m.now().UTC()
	m.audit = append(m.audit, entry)
	return nil
}
func (m *Memory) AuditSnapshot() []AuditEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AuditEntry(nil), m.audit...)
}
func (m *Memory) Reviews() []Review {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Review(nil), m.reviews...)
}
func (m *Memory) auditLocked(request string, p authn.Principal, tool, outcome, id, target, hash string) {
	m.audit = append(m.audit, AuditEntry{RequestID: request, ActorID: p.ActorID, Role: string(p.Role), Tool: tool, Outcome: outcome, ApprovalID: id, TargetID: target, DetailsHash: hash, At: m.now().UTC()})
}
func (m *Memory) CreateApproval(ctx context.Context, request string, p authn.Principal, tool, target, hash string) (Approval, error) {
	if err := ctx.Err(); err != nil {
		return Approval{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !policy.CanRequestApproval(p, policy.Tool(tool)) || len(hash) != 64 || target == "" {
		m.auditLocked(request, p, tool, "denied", "", target, hash)
		return Approval{}, ErrForbidden
	}
	id, err := RandomID()
	if err != nil {
		return Approval{}, err
	}
	now := m.now().UTC()
	a := Approval{ID: id, ActorID: p.ActorID, Tool: tool, TargetID: target, ArgsHash: hash, Status: "pending", CreatedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	m.approvals[id] = a
	m.auditLocked(request, p, tool, "requested", id, target, hash)
	return a, nil
}
func (m *Memory) ConfirmApproval(ctx context.Context, request, id string, p authn.Principal) (Approval, error) {
	if err := ctx.Err(); err != nil {
		return Approval{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvals[id]
	deny := func(err error) (Approval, error) {
		m.auditLocked(request, p, "confirm", "denied", id, a.TargetID, a.ArgsHash)
		return Approval{}, err
	}
	if !policy.CanConfirm(p) {
		return deny(ErrForbidden)
	}
	if !ok {
		return deny(ErrNotFound)
	}
	if p.ActorID == a.ActorID {
		return deny(ErrForbidden)
	}
	if a.Status == "expired" || !m.now().Before(a.ExpiresAt) {
		if a.Status != "consumed" {
			a.Status = "expired"
			m.approvals[id] = a
		}
		return deny(ErrExpired)
	}
	if a.Status != "pending" {
		return deny(ErrConflict)
	}
	a.ConfirmerID = p.ActorID
	a.Status = "confirmed"
	m.approvals[id] = a
	m.auditLocked(request, p, "confirm", "confirmed", id, a.TargetID, a.ArgsHash)
	return a, nil
}
func (m *Memory) ConsumeApproval(ctx context.Context, request, id string, p authn.Principal, tool, target, hash, resolution string) (Review, error) {
	if err := ctx.Err(); err != nil {
		return Review{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvals[id]
	deny := func(err error) (Review, error) {
		m.auditLocked(request, p, tool, "denied", id, target, hash)
		return Review{}, err
	}
	computed, hashErr := tools.HashMarkReviewedArgs(tools.MarkReviewedArgs{EventID: target, ResolutionCode: resolution})
	if hashErr != nil || computed != hash {
		return deny(ErrForbidden)
	}
	if p.Role != authn.Operator || p.ActorID == "" || !ok {
		return deny(ErrForbidden)
	}
	if a.ActorID != p.ActorID || a.Tool != tool || a.TargetID != target || a.ArgsHash != hash {
		return deny(ErrForbidden)
	}
	if a.Status == "consumed" {
		return deny(ErrConflict)
	}
	if a.Status == "expired" || !m.now().Before(a.ExpiresAt) {
		a.Status = "expired"
		m.approvals[id] = a
		return deny(ErrExpired)
	}
	if a.Status != "confirmed" || a.ConfirmerID == "" || a.ConfirmerID == p.ActorID {
		return deny(ErrForbidden)
	}
	switch resolution {
	case "investigated", "false_positive", "follow_up":
	default:
		return deny(ErrForbidden)
	}
	a.Status = "consumed"
	m.approvals[id] = a
	review := Review{EventID: target, ActorID: p.ActorID, ResolutionCode: resolution, ApprovalID: id}
	m.reviews = append(m.reviews, review)
	m.auditLocked(request, p, tool, "allowed", id, target, hash)
	return review, nil
}
