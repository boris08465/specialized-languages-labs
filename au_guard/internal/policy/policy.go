package policy

import "example.org/auguard/internal/authn"

type Tool string

const (
	ReadArtifact Tool = "read_artifact"
	HashArtifact Tool = "hash_artifact"
	MarkReviewed Tool = "mark_reviewed"
)

func CanInvoke(p authn.Principal, tool Tool) bool {
	if p.ActorID == "" || !authn.ValidRole(p.Role) {
		return false
	}
	switch tool {
	case ReadArtifact:
		return true
	case HashArtifact:
		return p.Role == authn.Operator || p.Role == authn.Administrator
	default:
		return false
	}
}
func CanRequestApproval(p authn.Principal, tool Tool) bool {
	return p.ActorID != "" && p.Role == authn.Operator && tool == MarkReviewed
}
func CanConfirm(p authn.Principal) bool { return p.ActorID != "" && p.Role == authn.Administrator }
