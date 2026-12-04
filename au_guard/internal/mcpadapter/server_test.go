package mcpadapter_test

import (
	"bytes"
	"context"
	"encoding/json"
	"example.org/auguard/internal/agent"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/mcpadapter"
	"example.org/auguard/internal/observe"
	storage "example.org/auguard/internal/store"
	"example.org/auguard/internal/tools"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const summary = "Событие EVT-17 принято на проверку."

func backend(root, db string, role authn.Role, logs *bytes.Buffer) (*mcp.Server, *storage.Store, func(), error) {
	reader, e := tools.NewArtifactReader(root, tools.ArtifactLimit)
	if e != nil {
		return nil, nil, nil, e
	}
	h, e := tools.NewHashArtifact(reader, tools.DefaultHashConfig())
	if e != nil {
		return nil, nil, nil, e
	}
	reg, e := agent.DefaultRegistry(reader, h)
	if e != nil {
		return nil, nil, nil, e
	}
	s, e := storage.Open(context.Background(), db)
	if e != nil {
		return nil, nil, nil, e
	}
	server, e := mcpadapter.NewServer(reg, s, authn.Principal{ActorID: "local-stdio", Role: role}, observe.New(logs))
	return server, s, func() { s.Close(); reader.Close() }, e
}
func fixtures(t *testing.T) (string, string) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "root")
	os.MkdirAll(filepath.Join(root, "fixtures"), 0700)
	os.WriteFile(filepath.Join(root, "fixtures/summary.txt"), []byte(summary), 0600)
	os.WriteFile(filepath.Join(root, "large"), bytes.Repeat([]byte("A"), 65537), 0600)
	os.Mkdir(filepath.Join(root, "directory"), 0700)
	outside := filepath.Join(base, "outside")
	os.WriteFile(outside, []byte("OUTSIDE_SENTINEL"), 0600)
	os.Symlink(outside, filepath.Join(root, "escape"))
	return root, filepath.Join(base, "private/state.db")
}
func TestSDKReadOnlyBoundary(t *testing.T) {
	root, path := fixtures(t)
	var logs bytes.Buffer
	server, db, close, e := backend(root, path, authn.Operator, &logs)
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ct, st := mcp.NewInMemoryTransports()
	ss, e := server.Connect(ctx, st, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer ss.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, e := client.Connect(ctx, ct, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer cs.Close()
	list, e := cs.ListTools(ctx, nil)
	if e != nil || len(list.Tools) != 2 {
		t.Fatal(list, e)
	}
	for _, tool := range list.Tools {
		raw, _ := json.Marshal(tool.InputSchema)
		if !strings.Contains(string(raw), `"additionalProperties":false`) || !strings.Contains(string(raw), `"required":["path"]`) {
			t.Fatal(string(raw))
		}
	}
	resource, e := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "guard://policy"})
	if e != nil || len(resource.Contents) != 1 || !strings.Contains(resource.Contents[0].Text, "local-stdio/operator") {
		t.Fatal(resource, e)
	}
	for _, name := range []string{"read_artifact", "hash_artifact"} {
		r, e := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"path": "fixtures/summary.txt"}})
		if e != nil || r.IsError {
			t.Fatal(r, e)
		}
		raw, _ := json.Marshal(r.StructuredContent)
		var v map[string]string
		json.Unmarshal(raw, &v)
		if name == "read_artifact" && v["content"] != summary {
			t.Fatal(v)
		}
		if name == "hash_artifact" && v["sha256"] != "c7aecad021788316ecbaae181eb129c23da54939634528ed60211656d3d59177" {
			t.Fatal(v)
		}
	}
	successes := func() int {
		rows, e := db.ListAudit(ctx, 100)
		if e != nil {
			t.Fatal(e)
		}
		n := 0
		for _, a := range rows {
			if a.Outcome == "success" {
				n++
			}
		}
		return n
	}
	before := successes()
	for _, name := range []string{"read_artifact", "hash_artifact"} {
		for _, path := range []string{"/etc/passwd", "../outside", "escape", "missing", "directory", "large"} {
			r, e := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"path": path}})
			if e == nil && !r.IsError {
				t.Fatal("accepted", name, path)
			}
		}
		for _, field := range []string{"role", "actor"} {
			r, e := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"path": "fixtures/summary.txt", field: "administrator"}})
			if e == nil && !r.IsError {
				t.Fatal("identity field accepted")
			}
		}
	}
	if successes() != before || before != 2 {
		t.Fatal("denial created successful audit")
	}
	if _, e := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "guard://unknown"}); e == nil || strings.Contains(e.Error(), root) {
		t.Fatal("unknown URI", e)
	}
	if strings.Contains(logs.String(), summary) || strings.Contains(logs.String(), "OUTSIDE_SENTINEL") {
		t.Fatal("audit log payload leak")
	}
}
func TestReaderHashPolicy(t *testing.T) {
	root, path := fixtures(t)
	var logs bytes.Buffer
	server, _, close, e := backend(root, path, authn.Reader, &logs)
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ct, st := mcp.NewInMemoryTransports()
	ss, _ := server.Connect(ctx, st, nil)
	defer ss.Close()
	cs, e := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer cs.Close()
	for _, name := range []string{"read_artifact", "hash_artifact"} {
		r, e := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"path": "fixtures/summary.txt"}})
		if name == "read_artifact" && (e != nil || r.IsError) {
			t.Fatal(r, e)
		}
		if name == "hash_artifact" && e == nil && !r.IsError {
			t.Fatal("reader hash allowed")
		}
	}
}
func TestMCPHelperProcess(t *testing.T) {
	if os.Getenv("MCP_TEST_HELPER") != "1" {
		return
	}
	if os.Getenv("AU_GUARD_API_KEY") != "" {
		os.Exit(9)
	}
	var logs bytes.Buffer
	server, _, close, e := backend(os.Getenv("MCP_TEST_ROOT"), os.Getenv("MCP_TEST_DB"), authn.Operator, &logs)
	if e != nil {
		os.Exit(8)
	}
	if os.Getenv("MCP_TEST_NOISE") == "1" {
		server.AddResource(&mcp.Resource{URI: "guard://policy", Name: "noise"}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			fmt.Println("debug")
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "guard://policy", Text: "test"}}}, nil
		})
	}
	e = server.Run(context.Background(), &mcp.StdioTransport{})
	close()
	if e != nil {
		os.Exit(7)
	}
	os.Exit(0)
}
func TestStdioTransportAndCorruption(t *testing.T) {
	t.Setenv("AU_GUARD_API_KEY", "TRAINING_TOKEN_SENTINEL")
	for _, noise := range []string{"0", "1"} {
		t.Run(noise, func(t *testing.T) {
			root, path := fixtures(t)
			exe, _ := os.Executable()
			cmd := exec.Command(exe, "-test.run=^TestMCPHelperProcess$")
			cmd.Env = []string{"LANG=C.UTF-8", "MCP_TEST_HELPER=1", "MCP_TEST_ROOT=" + root, "MCP_TEST_DB=" + path, "MCP_TEST_NOISE=" + noise}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			cs, e := mcp.NewClient(&mcp.Implementation{Name: "stdio-test", Version: "1"}, nil).Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
			if e != nil {
				t.Fatal(e)
			}
			_, e = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "guard://policy"})
			cs.Close()
			if noise == "0" && e != nil {
				t.Fatal(e)
			}
			if noise == "1" && e == nil {
				t.Fatal("stdout contamination accepted")
			}
			if strings.Contains(stderr.String(), "TRAINING_TOKEN_SENTINEL") {
				t.Fatal("env leak")
			}
		})
	}
}
