package main

import (
	"context"
	"example.org/auguard/internal/agent"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/config"
	"example.org/auguard/internal/mcpadapter"
	"example.org/auguard/internal/observe"
	storage "example.org/auguard/internal/store"
	"example.org/auguard/internal/tools"
	"flag"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"os"
	"os/signal"
	"syscall"
)

func run() error {
	root := flag.String("artifact-root", "var/artifacts", "trusted bootstrap root")
	db := flag.String("db", "var/mcp/state.db", "private DB")
	flag.Parse()
	if flag.NArg() != 0 || *root == "" || *db == "" {
		return fmt.Errorf("invalid configuration")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	rootPath, e := config.ArtifactRoot(*root)
	if e != nil {
		return e
	}
	reader, e := tools.NewArtifactReader(rootPath, tools.ArtifactLimit)
	if e != nil {
		return e
	}
	defer reader.Close()
	h, e := tools.NewHashArtifact(reader, tools.DefaultHashConfig())
	if e != nil {
		return e
	}
	reg, e := agent.DefaultRegistry(reader, h)
	if e != nil {
		return e
	}
	s, e := storage.Open(ctx, *db)
	if e != nil {
		return e
	}
	defer s.Close()
	server, e := mcpadapter.NewServer(reg, s, authn.Principal{ActorID: "local-stdio", Role: authn.Operator}, observe.New(os.Stderr))
	if e != nil {
		return e
	}
	return server.Run(ctx, &mcp.StdioTransport{})
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "ERR_MCP_SERVER")
		os.Exit(4)
	}
}
