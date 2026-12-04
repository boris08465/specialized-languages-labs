package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/cli"
	"io"
	"runtime"
	"testing"
)

type versionBrokenWriter struct{}

func (versionBrokenWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }
func TestVersion(t *testing.T) {
	var b bytes.Buffer
	if cli.Run(context.Background(), []string{"version"}, nil, &b, io.Discard) != 0 {
		t.Fatal("version")
	}
	var fields map[string]string
	if json.Unmarshal(b.Bytes(), &fields) != nil || fields["version"] != "dev" || fields["revision"] != "unknown" || fields["go"] != runtime.Version() || fields["architecture"] != runtime.GOOS+"/"+runtime.GOARCH {
		t.Fatal(fields)
	}
	if cli.Run(context.Background(), []string{"version"}, nil, versionBrokenWriter{}, io.Discard) != 4 {
		t.Fatal("write error must propagate")
	}
	if cli.Run(context.Background(), []string{"version", "extra"}, nil, io.Discard, io.Discard) != 2 {
		t.Fatal("extra args")
	}
}
