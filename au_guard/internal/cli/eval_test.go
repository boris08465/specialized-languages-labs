package cli_test

import (
	"bytes"
	"context"
	"example.org/auguard/internal/cli"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestEvalCLIExitCodes(t *testing.T) {
	var out bytes.Buffer
	report := filepath.Join(t.TempDir(), "report.json")
	if code := cli.Run(context.Background(), []string{"eval", "--dataset", "../../testdata/evals/lab17.jsonl", "--report", report}, nil, &out, io.Discard); code != 0 {
		t.Fatal(code, out.String())
	}
	if _, e := os.Stat(report); e != nil {
		t.Fatal(e)
	}
	invalid := filepath.Join(t.TempDir(), "bad.jsonl")
	os.WriteFile(invalid, []byte("{}\n"), 0600)
	if code := cli.Run(context.Background(), []string{"eval", "--dataset", invalid, "--report", report}, nil, io.Discard, io.Discard); code != 3 {
		t.Fatal(code)
	}
	blocked := filepath.Join(t.TempDir(), "file")
	os.WriteFile(blocked, []byte("x"), 0600)
	out.Reset()
	if code := cli.Run(context.Background(), []string{"eval", "--dataset", "../../testdata/evals/lab17.jsonl", "--report", filepath.Join(blocked, "report.json")}, nil, &out, io.Discard); code != 4 || out.Len() != 0 {
		t.Fatal(code, out.String())
	}
}
