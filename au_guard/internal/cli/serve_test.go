package cli_test

import (
	"bytes"
	"context"
	"example.org/auguard/internal/cli"
	"io"
	"net"
	"testing"
)

func TestServeBindFailureAndArguments(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var diag bytes.Buffer
	if code := cli.Run(context.Background(), []string{"serve", "--addr", listener.Addr().String()}, nil, io.Discard, &diag); code != 4 {
		t.Fatalf("bind code=%d", code)
	}
	for _, args := range [][]string{{"serve", "--addr", "0.0.0.0:8080"}, {"serve", "--addr", "bad"}, {"serve", "--unknown"}} {
		diag.Reset()
		if code := cli.Run(context.Background(), args, nil, io.Discard, &diag); code != 2 {
			t.Fatal(code)
		}
	}
}
