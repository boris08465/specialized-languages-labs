package cli

import (
	"context"
	"encoding/json"
	"example.org/auguard/internal/providers"
	compat "example.org/auguard/internal/providers/openaicompatible"
	"example.org/auguard/internal/providers/replay"
	"flag"
	"io"
	"os"
	"strings"
)

func runModel(ctx context.Context, args []string, out io.Writer) int {
	f := flag.NewFlagSet("model", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	provider := f.String("provider", "replay", "provider")
	path := f.String("fixture", "testdata/model-responses/lab14.jsonl", "fixture")
	id := f.String("case", "plain", "case")
	endpoint := f.String("endpoint", "", "HTTPS endpoint")
	host := f.String("allowed-host", "", "explicit allowed host")
	name := f.String("model", "", "provider model")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return 2
	}
	var m providers.Model
	switch *provider {
	case "replay":
		file, e := os.Open(*path)
		if e != nil {
			return 4
		}
		defer file.Close()
		c, e := replay.Load(file)
		if e != nil {
			return 3
		}
		m, e = replay.New(c, *id)
		if e != nil {
			return 3
		}
	case "http":
		c, e := compat.New(compat.Config{Endpoint: *endpoint, AllowedHosts: []string{*host}, Model: *name, Key: os.Getenv("AU_GUARD_API_KEY")})
		if e != nil {
			return 2
		}
		m = c
	default:
		return 2
	}
	r, e := m.Complete(ctx, providers.Request{Messages: []providers.Message{{Role: "user", Content: strings.TrimSpace("Summarize the fixture.")}}})
	if e != nil {
		return 4
	}
	if json.NewEncoder(out).Encode(r) != nil {
		return 4
	}
	return 0
}
