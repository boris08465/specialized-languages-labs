package cli

import (
	"context"
	"encoding/json"
	"example.org/auguard/internal/agent"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/providers/replay"
	storage "example.org/auguard/internal/store"
	"example.org/auguard/internal/tools"
	"flag"
	"io"
	"os"
	"path/filepath"
)

func writeTrace(path string, rows []agent.Trace) error {
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".trace-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	for _, row := range rows {
		if e := enc.Encode(row); e != nil {
			f.Close()
			return e
		}
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func runAgent(ctx context.Context, args []string, out io.Writer) int {
	f := flag.NewFlagSet("agent", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	fixture := f.String("fixture", "testdata/model-responses/lab15.jsonl", "replay corpus")
	id := f.String("case", "read", "case")
	steps := f.Int("max-steps", 6, "1..6")
	trace := f.String("trace", "var/agent/trace.jsonl", "trace")
	root := f.String("artifact-root", "testdata/artifacts", "trusted root")
	db := f.String("db", "var/agent/state.db", "private DB")
	if f.Parse(args) != nil || f.NArg() != 0 || *steps < 1 || *steps > 6 || *trace == "" {
		return 2
	}
	file, e := os.Open(*fixture)
	if e != nil {
		return 4
	}
	defer file.Close()
	c, e := replay.Load(file)
	if e != nil {
		return 3
	}
	m, e := replay.New(c, *id)
	if e != nil {
		return 3
	}
	reader, e := tools.NewArtifactReader(*root, tools.ArtifactLimit)
	if e != nil {
		return 4
	}
	defer reader.Close()
	hasher, e := tools.NewHashArtifact(reader, tools.DefaultHashConfig())
	if e != nil {
		return 4
	}
	reg, e := agent.DefaultRegistry(reader, hasher)
	if e != nil {
		return 4
	}
	s, e := storage.Open(ctx, *db)
	if e != nil {
		return 4
	}
	defer s.Close()
	r := agent.Runner{Model: m, Registry: reg, Store: s}
	result, runerr := r.Run(ctx, authn.Principal{ActorID: "local-agent", Role: authn.Operator}, agent.Request{Prompt: "Process the selected training fixture within policy.", ModelCase: *id, MaxSteps: *steps})
	if writeTrace(*trace, result.Trace) != nil {
		return 4
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return 4
	}
	if runerr != nil {
		if result.ErrorCode == "infrastructure" {
			return 4
		}
		if result.ErrorCode == "deadline" {
			return 5
		}
		return 3
	}
	return 0
}
