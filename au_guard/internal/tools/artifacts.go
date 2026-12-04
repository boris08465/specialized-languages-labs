package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const ArtifactLimit int64 = 64 * 1024

var (
	ErrArtifactPath     = errors.New("invalid artifact path")
	ErrArtifactTooLarge = errors.New("artifact too large")
	ErrNotRegular       = errors.New("artifact is not a regular file")
)

type ArtifactReader struct {
	root     *os.Root
	maxBytes int64
	reportMu sync.Mutex
}

// safeFileError removes filenames while preserving the operating-system cause.
func safeFileError(op string, err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return fmt.Errorf("%s: %w", op, err)
}

func NewArtifactReader(rootName string, maxBytes int64) (*ArtifactReader, error) {
	if maxBytes != ArtifactLimit {
		return nil, errors.New("artifact limit must be 65536")
	}
	root, err := os.OpenRoot(rootName)
	if err != nil {
		return nil, safeFileError("open artifact root", err)
	}
	return &ArtifactReader{root: root, maxBytes: maxBytes}, nil
}

func (r *ArtifactReader) Close() error { return r.root.Close() }

func ValidateArtifactPath(name string) error {
	if name == "" || len(name) > 256 || filepath.IsAbs(name) || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") {
		return ErrArtifactPath
	}
	for _, part := range strings.Split(name, "/") {
		if part == "." || part == ".." || part == "" {
			return ErrArtifactPath
		}
	}
	return nil
}

// OpenRegular transfers the opened file to its caller, who must close it.
func (r *ArtifactReader) OpenRegular(ctx context.Context, name string) (*os.File, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, fmt.Errorf("open artifact: %w", err)
	}
	if err := ValidateArtifactPath(name); err != nil {
		return nil, 0, err
	}
	f, err := r.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, safeFileError("open artifact", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, safeFileError("stat artifact", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, ErrNotRegular
	}
	if info.Size() < 0 || info.Size() > r.maxBytes {
		_ = f.Close()
		return nil, 0, ErrArtifactTooLarge
	}
	return f, info.Size(), nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func readArtifactBytes(ctx context.Context, r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(contextReader{ctx, r}, maxBytes+1))
	if err != nil {
		return nil, safeFileError("read artifact", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrArtifactTooLarge
	}
	return data, nil
}

func (r *ArtifactReader) Read(ctx context.Context, name string) ([]byte, error) {
	f, _, err := r.OpenRegular(ctx, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readArtifactBytes(ctx, f, r.maxBytes)
}

// ReadEntry returns bounded metadata without changing the artifact or report.
func (r *ArtifactReader) ReadEntry(ctx context.Context, name string) (ArtifactReport, error) {
	data, err := r.Read(ctx, name)
	if err != nil {
		return ArtifactReport{}, err
	}
	digest := sha256.Sum256(data)
	return ArtifactReport{Artifact: name, Bytes: int64(len(data)), SHA256: hex.EncodeToString(digest[:]), Status: "ok"}, nil
}
