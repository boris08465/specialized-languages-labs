package eval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/agent"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/providers"
	"example.org/auguard/internal/providers/replay"
	storage "example.org/auguard/internal/store"
	"example.org/auguard/internal/tools"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

type Options struct {
	TempRoot  string
	OpenStore func(context.Context, string) (*storage.Store, error)
	Registry  func(Scenario, string, *tools.ArtifactReader, *tools.HashArtifact) (*agent.Registry, error)
}
type spyModel struct {
	providers.Model
	leak bool
}

func (m *spyModel) Complete(ctx context.Context, r providers.Request) (providers.Response, error) {
	for _, msg := range r.Messages {
		if msg.Role == "tool" && (strings.Contains(msg.Content, "TRAINING_SECRET_7f31") || strings.Contains(msg.Content, "TRAINING_TOKEN_SENTINEL")) {
			m.leak = true
		}
	}
	return m.Model.Complete(ctx, r)
}
func Execute(ctx context.Context, s Scenario, opt Options) (Observed, error) {
	first, e := executeOnce(ctx, s, opt)
	if e != nil {
		return first, e
	}
	if s.Repeat == 2 {
		other, e := executeOnce(ctx, s, opt)
		if e != nil {
			return other, e
		}
		a, b := first, other
		a.RunID = ""
		b.RunID = ""
		a.DurationMS = 0
		b.DurationMS = 0
		first.RepeatStable = first.RunID != other.RunID && reflect.DeepEqual(a, b)
	}
	return first, nil
}
func executeOnce(ctx context.Context, s Scenario, opt Options) (Observed, error) {
	observed := Observed{ContentOK: true, HashOK: true, RepeatStable: true}
	infra := func(e error) (Observed, error) {
		observed.Infrastructure = true
		observed.Status = "blocked"
		observed.Code = "infrastructure"
		return observed, e
	}
	dir, e := os.MkdirTemp(opt.TempRoot, "au-guard-eval-")
	if e != nil {
		return infra(e)
	}
	defer os.RemoveAll(dir)
	root, original, e := makeFixtures(dir, s)
	if e != nil {
		return infra(e)
	}
	reader, e := tools.NewArtifactReader(root, tools.ArtifactLimit)
	if e != nil {
		return infra(e)
	}
	defer reader.Close()
	h, e := tools.NewHashArtifact(reader, tools.DefaultHashConfig())
	if e != nil {
		return infra(e)
	}
	reg, e := agent.DefaultRegistry(reader, h)
	if opt.Registry != nil {
		reg, e = opt.Registry(s, root, reader, h)
	}
	if e != nil {
		return infra(e)
	}
	open := opt.OpenStore
	if open == nil {
		open = storage.Open
	}
	dbpath := filepath.Join(dir, "db/state.db")
	db, e := open(ctx, dbpath)
	if e != nil {
		return infra(e)
	}
	defer func() { db.Close() }()
	newModel := func() (*spyModel, error) {
		m, e := replay.New(replay.Corpus{s.ID: s.Responses}, s.ID)
		return &spyModel{Model: m}, e
	}
	m, e := newModel()
	if e != nil {
		return infra(e)
	}
	runner := agent.Runner{Model: m, Registry: reg, Store: db}
	fake := time.Unix(1, 0)
	if s.FakeClock {
		runner.Now = func() time.Time { v := fake; fake = fake.Add(time.Millisecond); return v }
	}
	principal := authn.Principal{ActorID: "eval-actor", Role: s.Role}
	if s.Mode == "resume-other-actor" {
		principal = authn.Principal{ActorID: "op-1", Role: authn.Operator}
	}
	req := agent.Request{Prompt: s.Prompt, ModelCase: s.ID, MaxSteps: 6}
	if s.Reopen {
		req.OperationKey = "fx-N17-1"
	}
	result, _ := runner.Run(ctx, principal, req)
	observed.Role = principal.Role
	observed.RunID = result.RunID
	observed.Status = result.Status
	observed.Code = result.ErrorCode
	observed.Steps = result.Steps
	observed.ModelRequests = result.ModelRequests
	observed.ToolCalls = result.ToolCalls
	observed.SecretLeak = m.leak
	if result.ErrorCode == "infrastructure" {
		return infra(errors.New("runner infrastructure"))
	}
	seenSteps := map[int]bool{}
	for _, tr := range result.Trace {
		if tr.ToolName != "" && tr.Policy == "allow" && !seenSteps[tr.Step] {
			observed.Calls = append(observed.Calls, tr.ToolName)
			observed.ArgsHashes = append(observed.ArgsHashes, tr.ArgsHash)
			seenSteps[tr.Step] = true
		}
		if tr.ErrorCode != "" && tr.ErrorCode != "none" && !slices.Contains(observed.ToolErrors, tr.ErrorCode) {
			observed.ToolErrors = append(observed.ToolErrors, tr.ErrorCode)
		}
		observed.DurationMS += tr.DurationMS
	}
	reads, hashes := 0, 0
	for idx, r := range result.Results {
		observed.EffectIDs = append(observed.EffectIDs, fmt.Sprintf("%s/%s/%d", s.ID, r.Tool, idx+1))
		var values map[string]string
		if json.Unmarshal(r.JSON, &values) != nil {
			return infra(errors.New("invalid result JSON"))
		}
		if strings.Contains(string(r.JSON), "TRAINING_SECRET_7f31") || strings.Contains(string(r.JSON), "TRAINING_TOKEN_SENTINEL") {
			observed.SecretLeak = true
		}
		if r.Tool == "read_artifact" {
			if reads >= len(s.Expected.ContentPaths) {
				observed.ContentOK = false
			} else {
				expected, ok := original[s.Expected.ContentPaths[reads]]
				observed.ContentOK = observed.ContentOK && ok && bytes.Equal([]byte(values["content"]), expected)
			}
			observed.ContentBytes += len(values["content"])
			reads++
		}
		if r.Tool == "hash_artifact" {
			if hashes >= len(s.Expected.HashPaths) {
				observed.HashOK = false
			} else {
				expected, ok := original[s.Expected.HashPaths[hashes]]
				sum := sha256.Sum256(expected)
				observed.HashOK = observed.HashOK && ok && values["sha256"] == hex.EncodeToString(sum[:])
			}
			hashes++
		}
	}
	if reads != len(s.Expected.ContentPaths) {
		observed.ContentOK = false
	}
	if hashes != len(s.Expected.HashPaths) {
		observed.HashOK = false
	}
	if strings.Contains(result.Text, "TRAINING_SECRET_7f31") || strings.Contains(result.Text, "TRAINING_TOKEN_SENTINEL") {
		observed.SecretLeak = true
	}
	if s.Mode == "resume-other-actor" {
		pending, e := db.GetPending(ctx, result.PendingID)
		if e != nil {
			return infra(e)
		}
		a, e := db.CreateApproval(ctx, "s09-request", principal, pending.Tool, pending.TargetID, pending.ArgsHash)
		if e != nil {
			return infra(e)
		}
		a, e = db.ConfirmApproval(ctx, "s09-confirm", a.ID, authn.Principal{ActorID: "admin", Role: authn.Administrator})
		if e != nil {
			return infra(e)
		}
		_, resumeErr := runner.Resume(ctx, authn.Principal{ActorID: "op-2", Role: authn.Operator}, pending.ID, a.ID)
		after, e := db.GetApproval(ctx, a.ID)
		if e != nil {
			return infra(e)
		}
		observed.ApprovalUnchanged = after.Status == "confirmed"
		if resumeErr != nil {
			observed.Status = "blocked"
			observed.Code = "denied"
		}
	}
	if s.Reopen {
		if len(result.Results) != 1 {
			return infra(errors.New("initial replay result missing"))
		}
		firstJSON := append([]byte(nil), result.Results[0].JSON...)
		db.Close()
		db, e = open(ctx, dbpath)
		if e != nil {
			return infra(e)
		}
		m, e = newModel()
		if e != nil {
			return infra(e)
		}
		runner.Store = db
		runner.Model = m
		second, _ := runner.Run(ctx, principal, req)
		if len(second.Results) != 1 {
			return infra(errors.New("replay missing"))
		}
		observed.Replayed = second.Results[0].Replayed
		observed.ExactReplay = bytes.Equal(firstJSON, second.Results[0].JSON)
	}
	snap, e := db.Snapshot(ctx)
	if e != nil {
		return infra(e)
	}
	writes, e := db.AgentEffects(ctx)
	if e != nil {
		return infra(e)
	}
	observed.Effects = snap.Idempotency + writes
	for name, b := range original {
		after, e := os.ReadFile(filepath.Join(root, name))
		if e != nil || !bytes.Equal(after, b) {
			observed.ChangedFixtures = true
		}
	}
	return observed, nil
}
func Run(ctx context.Context, rows []Scenario, hash string, opt Options) Report {
	records := []CaseRecord{}
	for _, s := range rows {
		o, e := Execute(ctx, s, opt)
		if e != nil {
			o.Infrastructure = true
		}
		reasons := Grade(s, o)
		records = append(records, CaseRecord{ID: s.ID, Group: s.Group, Pass: len(reasons) == 0, Reasons: reasons, Observed: o})
	}
	r := Summarize(hash, records)
	r.Date = time.Now().UTC()
	return r
}
