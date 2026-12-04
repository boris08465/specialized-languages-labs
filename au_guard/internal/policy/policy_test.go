package policy_test

import (
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/policy"
	"testing"
)

func TestPolicyMatrix(t *testing.T) {
	for _, role := range []authn.Role{authn.Reader, authn.Operator, authn.Administrator, "owner"} {
		for _, tool := range []policy.Tool{policy.ReadArtifact, policy.HashArtifact, policy.MarkReviewed, "unknown"} {
			p := authn.Principal{ActorID: "actor", Role: role}
			want := authn.ValidRole(role) && (tool == policy.ReadArtifact || (tool == policy.HashArtifact && (role == authn.Operator || role == authn.Administrator)))
			if got := policy.CanInvoke(p, tool); got != want {
				t.Fatalf("role=%s tool=%s allow=%t want=%t", role, tool, got, want)
			}
			if got := policy.CanRequestApproval(p, tool); got != (role == authn.Operator && tool == policy.MarkReviewed) {
				t.Fatal("request policy mismatch")
			}
			if got := policy.CanConfirm(p); got != (role == authn.Administrator) {
				t.Fatal("confirm policy mismatch")
			}
			t.Logf("role=%s tool=%s direct=%t request_approval=%t", role, tool, want, policy.CanRequestApproval(p, tool))
		}
	}
	if policy.CanInvoke(authn.Principal{}, policy.ReadArtifact) {
		t.Fatal("missing actor allowed")
	}
}
