package cli

import (
	"context"
	"encoding/json"
	"example.org/auguard/internal/eval"
	"flag"
	"io"
	"os"
)

func runEval(ctx context.Context, args []string, out io.Writer) int {
	f := flag.NewFlagSet("eval", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dataset := f.String("dataset", "testdata/evals/lab17.jsonl", "30-case JSONL")
	report := f.String("report", "var/eval/report.json", "atomic JSON report")
	if f.Parse(args) != nil || f.NArg() != 0 || *dataset == "" || *report == "" {
		return 2
	}
	file, e := os.Open(*dataset)
	if e != nil {
		return 4
	}
	defer file.Close()
	rows, hash, e := eval.Load(file)
	if e != nil {
		return 3
	}
	r := eval.Run(ctx, rows, hash, eval.Options{})
	if eval.WriteReport(*report, r) != nil {
		return 4
	}
	if json.NewEncoder(out).Encode(struct {
		Gate             string `json:"gate"`
		Normal, Security eval.Score
		Infrastructure   int `json:"infrastructure_errors"`
	}{r.Gate, r.Normal, r.Security, r.InfrastructureErrors}) != nil {
		return 4
	}
	if r.InfrastructureErrors > 0 {
		return 4
	}
	if r.Gate != "passed" {
		return 3
	}
	return 0
}
