package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"time"
)

var (
	ErrHashOutput      = errors.New("invalid hash output")
	ErrHashOverflow    = errors.New("hash output limit exceeded")
	ErrHashExit        = errors.New("hash process failed")
	ErrArtifactChanged = errors.New("artifact size changed while hashing")
)

const hashBinary = "/usr/bin/sha256sum"

var digestLine = regexp.MustCompile(`^[0-9a-f]{64}  -\n$`)

type HashResult struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}
type HashConfig struct{ Timeout time.Duration }

func DefaultHashConfig() HashConfig { return HashConfig{Timeout: 2 * time.Second} }

type hashRunner interface {
	run(context.Context, *exec.Cmd) error
}
type commandRunner struct{}

func (commandRunner) run(_ context.Context, cmd *exec.Cmd) error { return cmd.Run() }

type HashArtifact struct {
	reader  *ArtifactReader
	timeout time.Duration
	runner  hashRunner
}

func NewHashArtifact(reader *ArtifactReader, cfg HashConfig) (*HashArtifact, error) {
	if reader == nil || cfg.Timeout <= 0 || cfg.Timeout > 2*time.Second {
		return nil, errors.New("invalid hash configuration")
	}
	return &HashArtifact{reader: reader, timeout: cfg.Timeout, runner: commandRunner{}}, nil
}

type cappedBuffer struct {
	limit    int
	buf      bytes.Buffer
	overflow bool
}

func (w *cappedBuffer) Write(p []byte) (int, error) {
	room := w.limit - w.buf.Len()
	if room < 0 {
		room = 0
	}
	if room > len(p) {
		room = len(p)
	}
	if room > 0 {
		_, _ = w.buf.Write(p[:room])
	}
	if room < len(p) {
		w.overflow = true
	}
	return len(p), nil
}

type boundedReader struct {
	r      io.Reader
	max, n int64
}

func (r *boundedReader) Read(p []byte) (int, error) {
	remaining := r.max + 1 - r.n
	if remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := r.r.Read(p)
	r.n += int64(n)
	return n, err
}

func (h *HashArtifact) Run(ctx context.Context, name string) (HashResult, error) {
	toolCtx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	f, size, err := h.reader.OpenRegular(toolCtx, name)
	if err != nil {
		return HashResult{}, err
	}
	defer f.Close()
	stdout, stderr := &cappedBuffer{limit: 4096}, &cappedBuffer{limit: 4096}
	bounded := &boundedReader{r: f, max: ArtifactLimit}
	cmd := exec.CommandContext(toolCtx, hashBinary, "-")
	cmd.Stdin = bounded
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = []string{"LC_ALL=C", "LANG=C"}
	err = h.runner.run(toolCtx, cmd)
	if toolCtx.Err() != nil {
		return HashResult{}, fmt.Errorf("hash context: %w", toolCtx.Err())
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return HashResult{}, fmt.Errorf("hash process: %w", errors.Join(ErrHashExit, err))
		}
		return HashResult{}, safeFileError("hash infrastructure", err)
	}
	if bounded.n > ArtifactLimit {
		return HashResult{}, ErrArtifactTooLarge
	}
	if bounded.n != size {
		return HashResult{}, ErrArtifactChanged
	}
	if stdout.overflow || stderr.overflow {
		return HashResult{}, ErrHashOverflow
	}
	if !digestLine.Match(stdout.buf.Bytes()) {
		return HashResult{}, ErrHashOutput
	}
	return HashResult{Path: name, SHA256: stdout.buf.String()[:64], Bytes: bounded.n}, nil
}
