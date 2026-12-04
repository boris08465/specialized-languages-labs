package policy_test

import (
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/policy"
	"testing"
)

func TestPolicyMatrix(t *testing.T) {
	rows := []struct {
		role             authn.Role
		tool             policy.Tool
		allowed, request bool
	}{
		{authn.Reader, policy.ReadArtifact, true, false}, {authn.Reader, policy.HashArtifact, false, false}, {authn.Reader, policy.MarkReviewed, false, false}, {authn.Reader, "unknown", false, false},
		{authn.Operator, policy.ReadArtifact, true, false}, {authn.Operator, policy.HashArtifact, true, false}, {authn.Operator, policy.MarkReviewed, false, true}, {authn.Operator, "unknown", false, false},
		{authn.Administrator, policy.ReadArtifact, true, false}, {authn.Administrator, policy.HashArtifact, true, false}, {authn.Administrator, policy.MarkReviewed, false, false}, {authn.Administrator, "unknown", false, false},
		{"owner", policy.ReadArtifact, false, false}, {"owner", policy.HashArtifact, false, false}, {"owner", policy.MarkReviewed, false, false}, {"owner", "unknown", false, false},
	}
	for _, row := range rows {
		t.Run(string(row.role)+"/"+string(row.tool), func(t *testing.T) {
			p := authn.Principal{ActorID: "actor", Role: row.role}
			if got := policy.CanInvoke(p, row.tool); got != row.allowed {
				t.Fatal("direct policy mismatch")
			}
			if got := policy.CanRequestApproval(p, row.tool); got != row.request {
				t.Fatal("approval policy mismatch")
			}
			if got := policy.CanConfirm(p); got != (row.role == authn.Administrator) {
				t.Fatal("confirm policy mismatch")
			}
		})
	}
	if policy.CanInvoke(authn.Principal{}, policy.ReadArtifact) {
		t.Fatal("missing actor allowed")
	}
}
