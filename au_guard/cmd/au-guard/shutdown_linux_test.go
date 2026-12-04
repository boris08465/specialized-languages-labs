package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestShutdownChild(t *testing.T) {
	if os.Getenv("AUGUARD_CHILD_MODE") == "" {
		return
	}
	os.Args = []string{"au-guard", "ingest", "--input", "-", "--workers", "1", "--queue", "1"}
	// Signal after readiness is safe: registration and owned streams already exist.
	startupReady = func() { fmt.Fprintln(os.Stderr, "CHILD_READY") }
	os.Exit(run())
}

type shutdownChild struct {
	cmd         *exec.Cmd
	in          io.WriteCloser
	wait        chan error
	diagnostics chan string
	waited      bool
}

func startShutdownChild(t *testing.T, mode string, out io.Writer) *shutdownChild {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestShutdownChild$")
	cmd.Env = append(os.Environ(), "AUGUARD_CHILD_MODE="+mode)
	cmd.Stdout = out
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = in.Close()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		_ = in.Close()
		t.Fatal(err)
	}
	h := &shutdownChild{cmd: cmd, in: in, wait: make(chan error, 1), diagnostics: make(chan string, 1)}
	ready := make(chan struct{})
	go func() {
		var lines strings.Builder
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			line := scanner.Text()
			lines.WriteString(line)
			lines.WriteByte('\n')
			if line == "CHILD_READY" {
				close(ready)
			}
		}
		h.diagnostics <- lines.String()
	}()
	go func() { h.wait <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = in.Close()
		if !h.waited {
			_ = cmd.Process.Kill()
			<-h.wait
			h.waited = true
		}
	})
	select {
	case <-ready:
	case err := <-h.wait:
		h.waited = true
		t.Fatalf("child exited before readiness: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("child readiness timeout")
	}
	return h
}

func signalAndWait(t *testing.T, h *shutdownChild, signal os.Signal) {
	t.Helper()
	start := time.Now()
	if err := h.cmd.Process.Signal(signal); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-h.wait:
		h.waited = true
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 130 {
			t.Fatalf("signal=%v expected exit=130, got %v", signal, err)
		}
		t.Logf("signal=%v exit=130 wait=%s", signal, time.Since(start))
	case <-time.After(3 * time.Second):
		_ = h.cmd.Process.Kill()
		<-h.wait
		h.waited = true
		t.Fatal("child did not finish in 3s; killed and reaped")
	}
	select {
	case text := <-h.diagnostics:
		if !strings.Contains(text, "ERR_CANCELED") {
			t.Fatalf("missing cancellation diagnosis: %s", text)
		}
	case <-time.After(time.Second):
		t.Fatal("stderr reader did not finish")
	}
}

func TestShutdownBlockedStdin(t *testing.T) {
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			h := startShutdownChild(t, "stdin", io.Discard)
			// The input pipe stays open and receives no bytes/EOF.
			signalAndWait(t, h, sig)
		})
	}
}

func pipeQueued(file *os.File) (int, error) {
	var queued int32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, file.Fd(), uintptr(syscall.TIOCINQ), uintptr(unsafe.Pointer(&queued)))
	if errno != 0 {
		return 0, errno
	}
	return int(queued), nil
}

func TestShutdownBlockedStdout(t *testing.T) {
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readEnd.Close()
	defer writeEnd.Close()
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, writeEnd.Fd(), syscall.F_SETPIPE_SZ, 4096)
	if errno != 0 {
		t.Fatalf("F_SETPIPE_SZ: %v", errno)
	}
	capacity, _, errno := syscall.Syscall(syscall.SYS_FCNTL, writeEnd.Fd(), syscall.F_GETPIPE_SZ, 0)
	if errno != 0 {
		t.Fatalf("F_GETPIPE_SZ: %v", errno)
	}
	h := startShutdownChild(t, "stdout", writeEnd)
	_ = writeEnd.Close()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := 0; i < 1000; i++ {
			if _, err := fmt.Fprintf(h.in, "{\"id\":\"e%04d\",\"kind\":\"auth\",\"severity\":1,\"message\":\"x\"}\n", i); err != nil {
				return
			}
		}
		_ = h.in.Close()
	}()
	// Always release the feeder, including assertion/setup failures.
	t.Cleanup(func() {
		_ = h.in.Close()
		select {
		case <-writerDone:
		case <-time.After(3 * time.Second):
			t.Error("input feeder did not finish")
		}
	})
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	queued := 0
	for {
		queued, err = pipeQueued(readEnd)
		if err != nil {
			t.Fatalf("TIOCINQ: %v", err)
		}
		if queued > 0 && int(capacity)-queued < 64 {
			break
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("stdout never filled: capacity=%d queued=%d", capacity, queued)
		}
	}
	t.Logf("stdout capacity=%d queued=%d free=%d next_JSONL_bytes=64: next atomic write cannot fit", capacity, queued, int(capacity)-queued)
	signalAndWait(t, h, os.Interrupt)
	_ = h.in.Close()
	_ = readEnd.Close()
	select {
	case <-writerDone:
	case <-time.After(3 * time.Second):
		t.Fatal("input feeder left behind")
	}
}
