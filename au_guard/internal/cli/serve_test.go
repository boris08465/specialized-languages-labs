package cli_test

import (
	"bytes"
	"context"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/cli"
	"io"
	"net"
	"path/filepath"
	"testing"
)

func TestServeBindFailureAndArguments(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if _, err := authn.InitTokens(dir); err != nil {
		t.Fatal(err)
	}
	var diag bytes.Buffer
	if code := cli.Run(context.Background(), []string{"serve", "--addr", listener.Addr().String(), "--tokens-file", filepath.Join(dir, "tokens.json"), "--artifact-root", "../../testdata/artifacts", "--db", filepath.Join(t.TempDir(), "private", "state.db")}, nil, io.Discard, &diag); code != 4 {
		t.Fatalf("bind code=%d", code)
	}
	for _, args := range [][]string{{"serve", "--addr", "0.0.0.0:8080"}, {"serve", "--addr", "bad"}, {"serve", "--unknown"}, {"serve", "--debug-addr", "0.0.0.0:6060"}, {"serve", "--debug-addr", "127.0.0.1:6061"}} {
		diag.Reset()
		if code := cli.Run(context.Background(), args, nil, io.Discard, &diag); code != 2 {
			t.Fatal(code)
		}
	}
}
