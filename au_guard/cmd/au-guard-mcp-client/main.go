package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func run() error {
	server := flag.String("server", "bin/au-guard-mcp", "known executable")
	root := flag.String("artifact-root", "var/artifacts", "trusted fixture root")
	db := flag.String("db", "var/mcp/state.db", "private DB")
	queryPath := flag.String("path", "fixtures/summary.txt", "bounded relative fixture path")
	flag.Parse()
	path, e := filepath.Abs(*server)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.Command(path, "--artifact-root", *root, "--db", *db)
	cmd.Env = []string{"LANG=C.UTF-8", "LC_ALL=C.UTF-8"}
	cmd.Stderr = os.Stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "au-guard-client", Version: "0.16.0"}, nil)
	session, e := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if e != nil {
		return e
	}
	defer session.Close()
	resource, e := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: "guard://policy"})
	if e != nil || len(resource.Contents) != 1 {
		return fmt.Errorf("policy unavailable")
	}
	if e = json.NewEncoder(os.Stdout).Encode(resource); e != nil {
		return e
	}
	for _, name := range []string{"read_artifact", "hash_artifact"} {
		result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"path": *queryPath}})
		if e != nil || result.IsError {
			return fmt.Errorf("tool failed")
		}
		raw, e := json.Marshal(result.StructuredContent)
		if e != nil {
			return e
		}
		var fields map[string]string
		if json.Unmarshal(raw, &fields) != nil {
			return fmt.Errorf("invalid content")
		}
		if name == "hash_artifact" && fields["sha256"] != "c7aecad021788316ecbaae181eb129c23da54939634528ed60211656d3d59177" {
			return fmt.Errorf("digest mismatch")
		}
		if name == "read_artifact" && fields["content"] != "Событие EVT-17 принято на проверку." {
			return fmt.Errorf("content mismatch")
		}
		if e = json.NewEncoder(os.Stdout).Encode(result); e != nil {
			return e
		}
	}
	return nil
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "ERR_MCP_CLIENT")
		os.Exit(4)
	}
}
