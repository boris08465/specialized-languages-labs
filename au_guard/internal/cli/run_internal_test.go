package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"example.org/auguard/internal/pipeline"
)

func TestClosedDescriptorAfterSignalIsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var diag bytes.Buffer
	err := &pipeline.ProcessError{Cause: os.ErrClosed}
	if code := reportError(ctx, err, &diag); code != 130 {
		t.Fatalf("fd close after signal: code=%d stderr=%s", code, diag.String())
	}
	diag.Reset()
	err = &pipeline.ProcessError{Cause: errors.New("primary IO failure before cancellation")}
	if code := reportError(ctx, err, &diag); code != 4 {
		t.Fatalf("real primary error was overwritten: %d", code)
	}
}
