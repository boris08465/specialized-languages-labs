package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func artifactFixture(t *testing.T) (*ArtifactReader, string, string) {
	t.Helper()
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"alpha.txt": "lab06 fixture alpha\n", "nested/beta.txt": "lab06 fixture beta\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(parent, "outside.txt"), []byte("outside fixture only"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"inside-link.txt": "alpha.txt", "escape-link.txt": "../outside.txt"} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatalf("symlink setup required on Linux: %v", err)
		}
	}
	r, err := NewArtifactReader(root, ArtifactLimit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, root, parent
}

func TestArtifactReaderPaths(t *testing.T) {
	r, root, parent := artifactFixture(t)
	for _, name := range []string{"alpha.txt", "nested/beta.txt", "inside-link.txt"} {
		data, err := r.Read(context.Background(), name)
		if err != nil || !strings.HasPrefix(string(data), "lab06 fixture ") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"missing", "../outside.txt", filepath.Join(parent, "outside.txt"), "nested/../../outside.txt", "", ".", "nested/./beta.txt", "alpha\\x", "a\x00b", strings.Repeat("a", 257), "escape-link.txt", "nested"} {
		data, err := r.Read(context.Background(), name)
		if err == nil || data != nil {
			t.Fatalf("unsafe path accepted: %q", name)
		}
		if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "outside fixture only") {
			t.Fatal("absolute root or contents leaked")
		}
	}
	t.Log("regular/nested/inside symlink accepted; traversal/absolute/escape symlink/directory rejected")
}

func TestArtifactReaderSize(t *testing.T) {
	r, root, _ := artifactFixture(t)
	for _, n := range []int{65536, 65537} {
		if err := os.WriteFile(filepath.Join(root, "size.txt"), bytes.Repeat([]byte("x"), n), 0600); err != nil {
			t.Fatal(err)
		}
		data, err := r.Read(context.Background(), "size.txt")
		if n == 65536 {
			if err != nil || len(data) != n {
				t.Fatalf("boundary %d: %v", n, err)
			}
		} else if !errors.Is(err, ErrArtifactTooLarge) || data != nil {
			t.Fatalf("overflow: len=%d %v", len(data), err)
		}
		t.Logf("bytes=%d accepted=%t", n, err == nil)
	}
	if data, err := readArtifactBytes(context.Background(), strings.NewReader(strings.Repeat("x", 65537)), 65536); !errors.Is(err, ErrArtifactTooLarge) || data != nil {
		t.Fatal("actual bytes after Stat not bounded")
	}
}

func TestArtifactFIFO(t *testing.T) {
	r, root, _ := artifactFixture(t)
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := r.Read(context.Background(), "pipe"); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatal(err)
		}
		t.Log("FIFO without writer rejected before blocking read")
	case <-time.After(time.Second):
		t.Fatal("FIFO open blocked without O_NONBLOCK")
	}
}

func TestArtifactCancellationAndEntry(t *testing.T) {
	r, root, _ := artifactFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if data, err := r.Read(ctx, "alpha.txt"); !errors.Is(err, context.Canceled) || data != nil {
		t.Fatalf("cancel: %v", err)
	}
	before, err := os.ReadFile(filepath.Join(root, "alpha.txt"))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := r.ReadEntry(context.Background(), "alpha.txt")
	if err != nil || entry.Bytes != 20 || entry.SHA256 != "a5063a52898ce0d67a3ebed2dc17398783a76f42143c68a0466c22ef1c3c258b" {
		t.Fatalf("entry=%+v err=%v", entry, err)
	}
	after, err := os.ReadFile(filepath.Join(root, "alpha.txt"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("read entry changed file")
	}
	t.Logf("read_artifact bytes=%d sha256=%s", entry.Bytes, entry.SHA256)
}

func TestArtifactAtomicReport(t *testing.T) {
	r, root, _ := artifactFixture(t)
	report := ArtifactReport{EventID: "demo_1", Artifact: "alpha.txt", Bytes: 20, Status: "ok"}
	if err := r.WriteReport(report); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(root, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got ArtifactReport
	if err := json.Unmarshal(before, &got); err != nil || got != report {
		t.Fatalf("partial report: %+v %v", got, err)
	}
	info, err := os.Stat(filepath.Join(root, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("broad report permissions: %o", info.Mode().Perm())
	}
	if bytes.Contains(before, []byte("lab06 fixture alpha")) {
		t.Fatal("report contains artifact body")
	}
	broken := errors.New("synthetic rename failure")
	if err := r.writeReportWith(report, func(string, string) error { return broken }); !errors.Is(err, broken) {
		t.Fatalf("fault lost: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(root, "report.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("failed rename damaged old report")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".report-") {
			t.Fatal("temporary report left after error")
		}
	}
	t.Logf("report mode=%04o; valid JSON; rename failure preserved old file; no temporary files", info.Mode().Perm())
}

func TestArtifactConcurrentReports(t *testing.T) {
	r, root, _ := artifactFixture(t)
	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- r.WriteReport(ArtifactReport{EventID: "demo_1", Artifact: "alpha.txt", Bytes: 20, Status: "ok"})
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "report.json"))
	if err != nil || !json.Valid(data) {
		t.Fatal("concurrent report is not complete JSON")
	}
}

func TestArtifactConstructor(t *testing.T) {
	if _, err := NewArtifactReader(t.TempDir(), 1); err == nil {
		t.Fatal("limit must be fixed")
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := NewArtifactReader(missing, ArtifactLimit); err == nil || strings.Contains(err.Error(), missing) {
		t.Fatalf("unsafe root error: %v", err)
	}
}
