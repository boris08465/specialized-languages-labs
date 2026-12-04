package cli_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.org/auguard/internal/cli"
)

const inputOne = `{"id":"demo_1","kind":"auth","severity":2,"message":"fixture"}`
const inputTwo = `{"id":"demo_2","kind":"file","severity":7,"message":"fixture"}`
const decisionOne = "{\"event_id\":\"demo_1\",\"action\":\"observe\",\"reason\":\"low_severity\"}\n"
const decisionTwo = "{\"event_id\":\"demo_2\",\"action\":\"review\",\"reason\":\"high_severity\"}\n"

func TestRunSuccess(t *testing.T) {
	var out, diag bytes.Buffer
	code := cli.Run(context.Background(), []string{"ingest"}, strings.NewReader(inputOne+"\n"+inputTwo), &out, &diag)
	if code != 0 || out.String() != decisionOne+decisionTwo || !strings.Contains(diag.String(), "read=2 succeeded=2 rejected=0 failed=0") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), diag.String())
	}
}

func TestRunEmpty(t *testing.T) {
	var out, diag bytes.Buffer
	code := cli.Run(context.Background(), []string{"ingest"}, strings.NewReader(""), &out, &diag)
	if code != 0 || out.Len() != 0 || !strings.Contains(diag.String(), "read=0 succeeded=0 rejected=0 failed=0") {
		t.Fatalf("empty: %d %q %q", code, out.String(), diag.String())
	}
}

func TestRunArguments(t *testing.T) {
	for _, args := range [][]string{
		nil, {"unknown"}, {"ingest", "--unknown"}, {"ingest", "--input"},
		{"ingest", "--workers", "zero"}, {"ingest", "--workers", "0"}, {"ingest", "--workers", "17"},
		{"ingest", "--queue", "0"}, {"ingest", "--queue", "65"},
		{"ingest", "--max-events", "0"}, {"ingest", "--max-events", "1001"},
		{"ingest", "--timeout", "0s"}, {"ingest", "--timeout", "-1s"},
		{"ingest", "--timeout", "99ms"}, {"ingest", "--timeout", "bad"},
		{"ingest", "extra"},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			var out, diag bytes.Buffer
			code := cli.Run(context.Background(), args, strings.NewReader(inputOne), &out, &diag)
			if code != 2 || out.Len() != 0 || diag.String() != "ERR_ARGUMENTS\n" {
				t.Fatalf("%d %q %q", code, out.String(), diag.String())
			}
		})
	}
}

func TestRunBadData(t *testing.T) {
	for _, input := range []string{
		`{"id":"demo_1","kind":"auth","PRIVATE_TEST_MARKER":true}`,
		`{"id":`, inputOne + inputOne,
		`{"id":"demo_1","kind":"auth","severity":11}`, "\n",
	} {
		var out, diag bytes.Buffer
		code := cli.Run(context.Background(), []string{"ingest"}, strings.NewReader(input), &out, &diag)
		if code != 3 || out.Len() != 0 || !strings.Contains(diag.String(), "ERR_DATA line=1") || strings.Contains(diag.String(), "PRIVATE_TEST_MARKER") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), diag.String())
		}
	}
}

func TestRunLineBoundary(t *testing.T) {
	for _, n := range []int{65536, 65537} {
		var out, diag bytes.Buffer
		input := inputOne + strings.Repeat(" ", n-len(inputOne)) + "\n"
		code := cli.Run(context.Background(), []string{"ingest"}, strings.NewReader(input), &out, &diag)
		if n == 65536 {
			if code != 0 || out.String() != decisionOne {
				t.Fatalf("exact limit: %d %q %q", code, out.String(), diag.String())
			}
		} else if code != 3 || out.Len() != 0 || !strings.Contains(diag.String(), "ERR_DATA") {
			t.Fatalf("overflow: %d %q %q", code, out.String(), diag.String())
		}
		t.Logf("record bytes=%d exit=%d", n, code)
	}
}

func TestRunPartialOutput(t *testing.T) {
	var out, diag bytes.Buffer
	code := cli.Run(context.Background(), []string{"ingest"}, strings.NewReader(inputOne+"\n{"), &out, &diag)
	if code != 3 || (out.String() != "" && out.String() != decisionOne) || !strings.Contains(diag.String(), "line=2") {
		t.Fatalf("%d %q %q", code, out.String(), diag.String())
	}
}

func TestRunMaxEvents(t *testing.T) {
	var out, diag bytes.Buffer
	code := cli.Run(context.Background(), []string{"ingest", "--max-events", "1"}, strings.NewReader(inputOne+"\n"+inputTwo), &out, &diag)
	if code != 3 || (out.String() != "" && out.String() != decisionOne) || !strings.Contains(diag.String(), "event_limit") {
		t.Fatalf("%d %q %q", code, out.String(), diag.String())
	}
}

func TestRunFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(path, []byte(inputOne), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	code := cli.Run(context.Background(), []string{"ingest", "--input", path}, strings.NewReader("invalid stdin"), &out, &diag)
	if code != 0 || out.String() != decisionOne {
		t.Fatalf("file: %d %q %q", code, out.String(), diag.String())
	}
	out.Reset()
	diag.Reset()
	code = cli.Run(context.Background(), []string{"ingest", "--input", path + "-missing"}, strings.NewReader(""), &out, &diag)
	if code != 4 || out.Len() != 0 || diag.String() != "ERR_IO\n" {
		t.Fatalf("missing file: %d %q %q", code, out.String(), diag.String())
	}
}

type failedReader struct{}

func (failedReader) Read([]byte) (int, error) { return 0, errors.New("synthetic reader error") }

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errors.New("synthetic writer error") }

func TestRunIOErrors(t *testing.T) {
	var out, diag bytes.Buffer
	if code := cli.Run(context.Background(), []string{"ingest"}, failedReader{}, &out, &diag); code != 4 || out.Len() != 0 {
		t.Fatalf("read: %d", code)
	}
	diag.Reset()
	if code := cli.Run(context.Background(), []string{"ingest"}, strings.NewReader(inputOne), failedWriter{}, &diag); code != 4 || !strings.Contains(diag.String(), "ERR_IO\n") {
		t.Fatalf("write: %d %q", code, diag.String())
	}
}

func TestRunContextCodes(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer stop()
	for _, tt := range []struct {
		ctx  context.Context
		code int
	}{{canceled, 130}, {expired, 5}} {
		var out, diag bytes.Buffer
		if code := cli.Run(tt.ctx, []string{"ingest"}, strings.NewReader(inputOne), &out, &diag); code != tt.code || out.Len() != 0 {
			t.Fatalf("want %d got %d", tt.code, code)
		}
	}
}

var _ io.Reader = failedReader{}

type borrowedReader struct {
	io.Reader
	closed bool
}

func (r *borrowedReader) Close() error { r.closed = true; return nil }

type borrowedWriter struct {
	bytes.Buffer
	closed bool
}

func (w *borrowedWriter) Close() error { w.closed = true; return nil }

func TestRunBorrowedStreamsNotClosed(t *testing.T) {
	in := &borrowedReader{Reader: strings.NewReader(inputOne)}
	out, diag := &borrowedWriter{}, &borrowedWriter{}
	if code := cli.Run(context.Background(), []string{"ingest"}, in, out, diag); code != 0 {
		t.Fatal(code)
	}
	if in.closed || out.closed || diag.closed {
		t.Fatal("Run closed a borrowed stream")
	}
	t.Log("borrowed stdin/stdout/stderr remain open")
}

type contextReader struct {
	ctx     context.Context
	started chan struct{}
}

func (r *contextReader) Read([]byte) (int, error) {
	close(r.started)
	<-r.ctx.Done()
	return 0, r.ctx.Err()
}

func TestRunContextDuringRead(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		name := "cancel"
		if deadline {
			name = "deadline"
		}
		t.Run(name, func(t *testing.T) {
			duration := time.Second
			if deadline {
				duration = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), duration)
			defer cancel()
			reader := &contextReader{ctx: ctx, started: make(chan struct{})}
			var out, diag bytes.Buffer
			done := make(chan int, 1)
			go func() { done <- cli.Run(ctx, []string{"ingest"}, reader, &out, &diag) }()
			select {
			case <-reader.started:
			case <-time.After(time.Second):
				t.Fatal("reader not started")
			}
			want := 5
			if !deadline {
				cancel()
				want = 130
			}
			select {
			case code := <-done:
				if code != want || out.Len() != 0 {
					t.Fatalf("code=%d want=%d stdout=%q stderr=%q", code, want, out.String(), diag.String())
				}
				t.Logf("blocked cooperative read: exit=%d", code)
			case <-time.After(time.Second):
				t.Fatal("Run did not return after context completion")
			}
		})
	}
}
