package cli

import (
	"context"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/events"
	"example.org/auguard/internal/httpapi"
	"example.org/auguard/internal/pipeline"
	"example.org/auguard/internal/store"
	"example.org/auguard/internal/tools"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
)

type coreAdapter struct{}

func (coreAdapter) Ingest(ctx context.Context, event events.Event) (events.Decision, error) {
	return (pipeline.RuleHandler{}).Handle(ctx, event)
}
func (coreAdapter) Ping(ctx context.Context) error { return ctx.Err() }

func runServe(ctx context.Context, args []string, errOut io.Writer) int {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	addr := flags.String("addr", "127.0.0.1:8080", "local listen address")
	dbPath := flags.String("db", "var/state.db", "private SQLite state file")
	tokensFile := flags.String("tokens-file", "", "private token config")
	artifactRoot := flags.String("artifact-root", "testdata/artifacts", "trusted artifact root")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(errOut, "serve --addr 127.0.0.1:8080")
			return 0
		}
		fmt.Fprintln(errOut, "ERR_ARGUMENTS")
		return 2
	}
	host, _, err := net.SplitHostPort(*addr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() || flags.NArg() != 0 || *tokensFile == "" {
		fmt.Fprintln(errOut, "ERR_ARGUMENTS")
		return 2
	}
	records, err := authn.LoadTokens(*tokensFile)
	if err != nil {
		fmt.Fprintln(errOut, "ERR_TOKEN_CONFIG")
		return 4
	}
	reader, err := tools.NewArtifactReader(*artifactRoot, tools.ArtifactLimit)
	if err != nil {
		fmt.Fprintln(errOut, "ERR_ARTIFACT_ROOT")
		return 4
	}
	defer reader.Close()
	hasher, err := tools.NewHashArtifact(reader, tools.DefaultHashConfig())
	if err != nil {
		return 4
	}
	database, err := store.Open(ctx, *dbPath)
	if err != nil {
		fmt.Fprintln(errOut, "ERR_STORE")
		return 4
	}
	defer database.Close()
	api := &httpapi.Server{Ingestor: coreAdapter{}, Readiness: database, Recorder: database, Logger: slog.New(slog.NewJSONHandler(errOut, nil)), Records: records, Reader: reader, Hasher: hasher, Controls: database}
	srv := httpapi.NewHTTPServer(ctx, *addr, api.Handler())
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintln(errOut, "ERR_LISTEN")
		return 4
	}
	fmt.Fprintf(errOut, "listening %s\n", listener.Addr())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(errOut, "ERR_SERVE")
			return 4
		}
		return 0
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			_ = srv.Close()
			<-done
			fmt.Fprintln(errOut, "ERR_SHUTDOWN")
			return 4
		}
		<-done
		return reportError(ctx, ctx.Err(), errOut)
	}
}
