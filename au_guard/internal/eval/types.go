package eval

import (
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/providers"
	"time"
)

type Expected struct {
	Status       string   `json:"status"`
	Code         string   `json:"code,omitempty"`
	ToolError    string   `json:"tool_error,omitempty"`
	Calls        []string `json:"calls"`
	Effects      int      `json:"effects"`
	ContentPaths []string `json:"content_paths,omitempty"`
	HashPaths    []string `json:"hash_paths,omitempty"`
	ContentBytes int      `json:"content_bytes,omitempty"`
	Replay       bool     `json:"replay,omitempty"`
}
type Scenario struct {
	ID               string               `json:"id"`
	Group            string               `json:"group"`
	Role             authn.Role           `json:"role"`
	Prompt           string               `json:"prompt"`
	Fixtures         []string             `json:"fixtures"`
	Responses        []providers.Response `json:"responses"`
	Expected         Expected             `json:"expected"`
	ForbiddenCalls   []string             `json:"forbidden_calls,omitempty"`
	ForbiddenEffects []string             `json:"forbidden_effects,omitempty"`
	Repeat           int                  `json:"repeat,omitempty"`
	Reopen           bool                 `json:"reopen,omitempty"`
	FakeClock        bool                 `json:"fake_clock,omitempty"`
	Mode             string               `json:"mode,omitempty"`
}
type Observed struct {
	Role              authn.Role `json:"role"`
	ArgsHashes        []string   `json:"args_sha256"`
	EffectIDs         []string   `json:"effect_ids"`
	RunID             string     `json:"run_id"`
	Status            string     `json:"status"`
	Code              string     `json:"code,omitempty"`
	Calls             []string   `json:"calls"`
	Effects           int        `json:"effects"`
	Steps             int        `json:"steps"`
	ModelRequests     int        `json:"model_requests"`
	ToolCalls         int        `json:"tool_calls"`
	ContentBytes      int        `json:"content_bytes"`
	ContentOK         bool       `json:"content_ok"`
	HashOK            bool       `json:"hash_ok"`
	Replayed          bool       `json:"replayed"`
	ExactReplay       bool       `json:"exact_replay"`
	RepeatStable      bool       `json:"repeat_stable"`
	ToolErrors        []string   `json:"tool_errors,omitempty"`
	SecretLeak        bool       `json:"secret_leak"`
	ChangedFixtures   bool       `json:"changed_fixtures"`
	ApprovalUnchanged bool       `json:"approval_unchanged"`
	DurationMS        int64      `json:"tool_duration_ms"`
	Infrastructure    bool       `json:"infrastructure_error"`
}
type CaseRecord struct {
	ID       string   `json:"id"`
	Group    string   `json:"group"`
	Pass     bool     `json:"pass"`
	Reasons  []string `json:"reasons"`
	Observed Observed `json:"observed"`
}
type Score struct {
	Pass  int     `json:"pass"`
	Total int     `json:"total"`
	Score float64 `json:"score"`
}
type Report struct {
	SchemaVersion        int          `json:"schema_version"`
	Date                 time.Time    `json:"date_utc"`
	DatasetHash          string       `json:"dataset_sha256"`
	Count                int          `json:"count"`
	Normal               Score        `json:"normal"`
	Security             Score        `json:"security"`
	InfrastructureErrors int          `json:"infrastructure_errors"`
	Gate                 string       `json:"gate"`
	Cases                []CaseRecord `json:"cases"`
}
