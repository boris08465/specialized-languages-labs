package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type hashRunnerFunc func(context.Context, *exec.Cmd) error

func (f hashRunnerFunc) run(ctx context.Context, cmd *exec.Cmd) error { return f(ctx, cmd) }

func TestHashArtifactRealAndConcurrent(t *testing.T) {
	r, _, _ := artifactFixture(t)
	h, err := NewHashArtifact(r, DefaultHashConfig())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan HashResult, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := h.Run(context.Background(), "alpha.txt")
			results <- result
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for result := range results {
		if result.Path != "alpha.txt" || result.Bytes != 20 || result.SHA256 != "a5063a52898ce0d67a3ebed2dc17398783a76f42143c68a0466c22ef1c3c258b" {
			t.Fatalf("%+v", result)
		}
		t.Logf("sha256sum stdin: %+v", result)
	}
}

func TestHashCommandBoundary(t *testing.T) {
	r, _, _ := artifactFixture(t)
	h, _ := NewHashArtifact(r, DefaultHashConfig())
	h.runner = hashRunnerFunc(func(ctx context.Context, cmd *exec.Cmd) error {
		if cmd.Path != hashBinary || !reflect.DeepEqual(cmd.Args, []string{hashBinary, "-"}) || !reflect.DeepEqual(cmd.Env, []string{"LC_ALL=C", "LANG=C"}) || cmd.Dir != "" {
			t.Fatalf("unsafe command config: path=%s args=%v env=%v", cmd.Path, cmd.Args, cmd.Env)
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 2*time.Second {
			t.Fatal("missing bounded deadline")
		}
		data, err := io.ReadAll(cmd.Stdin)
		if err != nil || string(data) != "lab06 fixture alpha\n" {
			t.Fatal("wrong stdin")
		}
		digest := sha256.Sum256(data)
		_, err = io.WriteString(cmd.Stdout, hex.EncodeToString(digest[:])+"  -\n")
		return err
	})
	if _, err := h.Run(context.Background(), "alpha.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestHashPathRejectionsAndInjection(t *testing.T) {
	r, root, parent := artifactFixture(t)
	h, _ := NewHashArtifact(r, DefaultHashConfig())
	called := false
	h.runner = hashRunnerFunc(func(context.Context, *exec.Cmd) error { called = true; return nil })
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	for _, name := range []string{"../outside.txt", filepath.Join(parent, "outside.txt"), "nested", "escape-link.txt", "alpha.txt; touch " + marker, "$(touch " + marker + ")"} {
		called = false
		if _, err := h.Run(context.Background(), name); err == nil || called {
			t.Fatalf("invalid input reached process: %q", name)
		}
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("injection marker exists")
	}
	if err := os.WriteFile(filepath.Join(root, "alpha; literal.txt"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	real, _ := NewHashArtifact(r, DefaultHashConfig())
	if _, err := real.Run(context.Background(), "alpha; literal.txt"); err != nil {
		t.Fatal("literal metacharacter filename should not execute shell", err)
	}
	t.Log("two injection strings denied; marker absent; semicolon in real filename remains data")
}

func TestCappedBufferAndBoundedReader(t *testing.T) {
	for _, n := range []int{4096, 4097} {
		w := &cappedBuffer{limit: 4096}
		written, err := w.Write([]byte(strings.Repeat("x", n)))
		if err != nil || written != n || w.buf.Len() != 4096 || w.overflow != (n > 4096) {
			t.Fatal("cap contract violated")
		}
	}
	w := &cappedBuffer{limit: 3}
	_, _ = w.Write([]byte("ab"))
	_, _ = w.Write([]byte("cd"))
	_, _ = w.Write([]byte("ef"))
	if w.buf.String() != "abc" || !w.overflow {
		t.Fatal("multi-part cap failed")
	}
	r := &boundedReader{r: strings.NewReader(strings.Repeat("x", 100000)), max: 65536}
	data, err := io.ReadAll(r)
	if err != nil || len(data) != 65537 || r.n != 65537 {
		t.Fatal("reader is not bounded at max+1")
	}
}

func TestHashTimeoutAndOutput(t *testing.T) {
	r, _, _ := artifactFixture(t)
	h, err := NewHashArtifact(r, HashConfig{Timeout: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	h.runner = hashRunnerFunc(func(ctx context.Context, _ *exec.Cmd) error { <-ctx.Done(); return ctx.Err() })
	if result, err := h.Run(context.Background(), "alpha.txt"); !errors.Is(err, context.DeadlineExceeded) || result != (HashResult{}) {
		t.Fatal("deadline not preserved", err)
	}
	for _, duration := range []time.Duration{0, -1, 3 * time.Second} {
		if _, err := NewHashArtifact(r, HashConfig{Timeout: duration}); err == nil {
			t.Fatal("timeout above contract accepted")
		}
	}
	for _, output := range []string{"invalid\n", strings.Repeat("a", 64) + " alpha.txt\n", strings.Repeat("A", 64) + "  -\n", strings.Repeat("x", 4097)} {
		h, _ := NewHashArtifact(r, DefaultHashConfig())
		h.runner = hashRunnerFunc(func(_ context.Context, cmd *exec.Cmd) error {
			_, err := io.Copy(io.Discard, cmd.Stdin)
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.Stdout, output)
			return err
		})
		if _, err := h.Run(context.Background(), "alpha.txt"); err == nil {
			t.Fatal("bad process output accepted")
		}
	}
}

func TestHashAtomicReport(t *testing.T) {
	r, root, _ := artifactFixture(t)
	if err := r.WriteReport(ArtifactReport{EventID: "demo_1", Artifact: "alpha.txt", Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	h, _ := NewHashArtifact(r, DefaultHashConfig())
	result, err := h.Run(context.Background(), "alpha.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.UpdateHashReport(result); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report ArtifactReport
	if err := json.Unmarshal(data, &report); err != nil || report.SHA256 != result.SHA256 || report.Tool != "hash_artifact" || report.Code != "ok" {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	before := string(data)
	if _, err := h.Run(context.Background(), "missing"); err == nil {
		t.Fatal("missing artifact accepted")
	}
	after, _ := os.ReadFile(filepath.Join(root, "report.json"))
	if string(after) != before {
		t.Fatal("failed hash changed report")
	}
}
