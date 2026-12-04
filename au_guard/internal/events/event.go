package events

import (
	"strings"
	"unicode/utf8"
)

type Event struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Severity int    `json:"severity"`
	Message  string `json:"message"`
	Artifact string `json:"artifact,omitempty"`
}

// Validate checks the original input without changing or normalizing it.
func (e Event) Validate() error {
	if len(e.ID) < 1 || len(e.ID) > 64 {
		return &ValidationError{Field: "id"}
	}
	for i := 0; i < len(e.ID); i++ {
		b := e.ID[i]
		allowed := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') || b == '_' || b == '-'
		if !allowed {
			return &ValidationError{Field: "id"}
		}
	}
	switch e.Kind {
	case "auth", "file", "process":
	default:
		return &ValidationError{Field: "kind"}
	}
	if e.Severity < 0 || e.Severity > 10 {
		return &ValidationError{Field: "severity"}
	}
	if len(e.Message) > 4096 || !utf8.ValidString(e.Message) {
		return &ValidationError{Field: "message"}
	}
	if len(e.Artifact) > 256 || strings.HasPrefix(e.Artifact, "/") ||
		strings.ContainsAny(e.Artifact, "\\\x00") {
		return &ValidationError{Field: "artifact"}
	}
	for _, component := range strings.Split(e.Artifact, "/") {
		if component == ".." {
			return &ValidationError{Field: "artifact"}
		}
	}
	return nil
}
