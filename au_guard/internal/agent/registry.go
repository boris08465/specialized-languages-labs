package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/providers"
	"time"
)

type ToolDescriptor struct {
	Name, Class                  string
	InputSchema                  json.RawMessage
	Timeout                      time.Duration
	MaxResult                    int
	Idempotent, RequiresApproval bool
}
type Tool interface {
	Descriptor() ToolDescriptor
	Execute(context.Context, authn.Principal, json.RawMessage) (json.RawMessage, error)
}
type Validator interface {
	Canonicalize(json.RawMessage) (json.RawMessage, string, string, error)
}
type registered struct {
	tool     Tool
	desc     ToolDescriptor
	schema   *providers.CompiledSchema
	validate Validator
}
type Registry struct{ tools map[string]registered }

func NewRegistry() *Registry { return &Registry{tools: map[string]registered{}} }
func (r *Registry) Register(t Tool) error {
	if r.tools == nil {
		r.tools = map[string]registered{}
	}
	if t == nil {
		return errors.New("invalid tool")
	}
	d := t.Descriptor()
	v, ok := t.(Validator)
	if !ok || !providers.ValidName(d.Name) || d.Timeout < 100*time.Millisecond || d.Timeout > 10*time.Second || d.MaxResult < 1 || d.MaxResult > 65536 || (d.Class != "read" && d.Class != "process" && d.Class != "write") || (d.Class == "write" && (!d.RequiresApproval || !d.Idempotent)) {
		return errors.New("invalid tool descriptor")
	}
	if _, ok = r.tools[d.Name]; ok {
		return errors.New("duplicate tool")
	}
	s, e := providers.CompileSchema(d.InputSchema)
	if e != nil {
		return e
	}
	d.InputSchema = append(json.RawMessage(nil), d.InputSchema...)
	r.tools[d.Name] = registered{t, d, s, v}
	return nil
}
func CanonicalHash(name string, raw []byte) string {
	h := sha256.Sum256(append([]byte("au_guard/"+name+"/v1\n"), raw...))
	return hex.EncodeToString(h[:])
}
func (r *Registry) validate(name string, raw json.RawMessage) (registered, json.RawMessage, string, string, error) {
	x, ok := r.tools[name]
	if !ok {
		return x, nil, "", "", errors.New("unknown_tool")
	}
	if x.schema.Validate(raw) != nil {
		return x, nil, "", "", errors.New("invalid_arguments")
	}
	canonical, hash, target, e := x.validate.Canonicalize(raw)
	return x, canonical, hash, target, e
}
