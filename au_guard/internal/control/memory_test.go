package control

import (
	"context"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/tools"
	"sync"
	"testing"
	"time"
)

var operator = authn.Principal{ActorID: "operator", Role: authn.Operator}
var admin = authn.Principal{ActorID: "admin", Role: authn.Administrator}

func confirmed(t *testing.T) (*Memory, Approval, string) {
	t.Helper()
	m := NewMemory()
	hash, err := tools.HashMarkReviewedArgs(tools.MarkReviewedArgs{EventID: "evt-007", ResolutionCode: "investigated"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := m.CreateApproval(context.Background(), "req", operator, "mark_reviewed", "evt-007", hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.ConfirmApproval(context.Background(), "req", a.ID, admin); err != nil {
		t.Fatal(err)
	}
	return m, a, hash
}
func TestApprovalBindingMatrix(t *testing.T) {
	for _, change := range []string{"actor", "tool", "target", "hash", "resolution", "approval"} {
		t.Run(change, func(t *testing.T) {
			m, a, hash := confirmed(t)
			p := operator
			tool, target, resolution, id := "mark_reviewed", "evt-007", "investigated", a.ID
			switch change {
			case "actor":
				p.ActorID = "other"
			case "tool":
				tool = "hash_artifact"
			case "target":
				target = "evt-008"
			case "hash":
				hash = "bad"
			case "resolution":
				resolution = "false_positive"
			case "approval":
				id = "missing"
			}
			if _, err := m.ConsumeApproval(context.Background(), "req", id, p, tool, target, hash, resolution); !errors.Is(err, ErrForbidden) {
				t.Fatal("binding change accepted", err)
			}
			if len(m.Reviews()) != 0 {
				t.Fatal("denied call created effect")
			}
		})
	}
}
func TestApprovalSingleUseAndConcurrentReplay(t *testing.T) {
	m, a, hash := confirmed(t)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := m.ConsumeApproval(context.Background(), "req", a.ID, operator, "mark_reviewed", "evt-007", hash, "investigated")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	ok, conflicts := 0, 0
	for err := range results {
		if err == nil {
			ok++
		} else if errors.Is(err, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if ok != 1 || conflicts != 1 || len(m.Reviews()) != 1 {
		t.Fatalf("success=%d conflict=%d effects=%d", ok, conflicts, len(m.Reviews()))
	}
	t.Log("two concurrent consumers: one allowed, one conflict, one ReviewLog effect")
}
func TestApprovalTTLAndIndependentConfirm(t *testing.T) {
	m := NewMemory()
	now := time.Now()
	m.now = func() time.Time { return now }
	hash, _ := tools.HashMarkReviewedArgs(tools.MarkReviewedArgs{EventID: "evt-007", ResolutionCode: "investigated"})
	a, err := m.CreateApproval(context.Background(), "req", operator, "mark_reviewed", "evt-007", hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.ConfirmApproval(context.Background(), "req", a.ID, authn.Principal{ActorID: operator.ActorID, Role: authn.Administrator}); !errors.Is(err, ErrForbidden) {
		t.Fatal("self confirm accepted")
	}
	now = now.Add(2 * time.Minute)
	if _, err = m.ConfirmApproval(context.Background(), "req", a.ID, admin); !errors.Is(err, ErrExpired) {
		t.Fatal("expired approval revived")
	}
	if _, err = m.ConsumeApproval(context.Background(), "req", a.ID, operator, "mark_reviewed", "evt-007", hash, "investigated"); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	if len(m.Reviews()) != 0 {
		t.Fatal("expired effect")
	}
}
