package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"syscall"

	"example.org/auguard/internal/config"
	"example.org/auguard/internal/events"
	"example.org/auguard/internal/pipeline"
)

// Run borrows in/out/errOut. It closes only input files it opens itself.
func Run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) > 0 && args[0] == "version" {
		return runVersion(args[1:], out)
	}
	if len(args) > 0 && args[0] == "model" {
		return runModel(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "agent" {
		return runAgent(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "eval" {
		return runEval(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "token" {
		return runToken(args[1:], out, errOut)
	}
	if len(args) > 0 && args[0] == "serve" {
		return runServe(ctx, args[1:], errOut)
	}
	if len(args) == 0 || args[0] != "ingest" {
		fmt.Fprintln(errOut, "ERR_ARGUMENTS")
		return 2
	}
	cfg := config.Default()
	flags := flag.NewFlagSet("ingest", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	input := flags.String("input", "-", "input file or - for stdin")
	flags.IntVar(&cfg.Workers, "workers", cfg.Workers, "worker count")
	flags.IntVar(&cfg.Queue, "queue", cfg.Queue, "queue capacity")
	flags.IntVar(&cfg.MaxEvents, "max-events", cfg.MaxEvents, "maximum event count")
	flags.DurationVar(&cfg.Timeout, "timeout", cfg.Timeout, "operation timeout")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *input == "" || cfg.Validate() != nil {
		fmt.Fprintln(errOut, "ERR_ARGUMENTS")
		return 2
	}
	callerCtx := ctx
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	if ctx.Err() != nil {
		return reportError(ctx, ctx.Err(), errOut)
	}
	if *input != "-" {
		file, err := os.Open(*input)
		if err != nil {
			return reportError(ctx, err, errOut)
		}
		defer file.Close()
		in = file
	}
	source := pipeline.NewJSONLSource(in, cfg.MaxLineBytes, cfg.MaxEvents)
	handler := pipeline.RuleHandler{}
	encoder := json.NewEncoder(out)
	stats, err := pipeline.Process(ctx, source, handler, cfg.Workers, cfg.Queue,
		func(d events.Decision) error { return encoder.Encode(d) })
	// The signal watcher can close owned fds before cancellation has propagated
	// to this timeout child. Classify that side effect using the original caller.
	if callerCtx.Err() != nil && closedDescriptor(err) {
		err = callerCtx.Err()
		stats.Failed = 0
	}
	fmt.Fprintf(errOut, "read=%d succeeded=%d rejected=%d failed=%d max_active=%d\n",
		stats.Read, stats.Succeeded, stats.Rejected, stats.Failed, stats.MaxActive)
	if err != nil {
		return reportError(ctx, err, errOut)
	}
	return 0

}

func reportError(ctx context.Context, err error, errOut io.Writer) int {
	var processErr *pipeline.ProcessError
	if ctx.Err() != nil && (!errors.As(err, &processErr) || closedDescriptor(err)) {
		err = ctx.Err()
	}
	code, diagnostic := 4, "ERR_IO"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		code, diagnostic = 5, "ERR_DEADLINE"
	case errors.Is(err, context.Canceled):
		code, diagnostic = 130, "ERR_CANCELED"
	case errors.Is(err, events.ErrInvalidEvent), errors.Is(err, pipeline.ErrInvalidJSON),
		errors.Is(err, pipeline.ErrTrailingJSON), errors.Is(err, pipeline.ErrLineTooLong),
		errors.Is(err, pipeline.ErrMaxEvents):
		code, diagnostic = 3, "ERR_DATA"
	}
	var sourceErr *pipeline.SourceError
	if errors.As(err, &sourceErr) {
		fmt.Fprintf(errOut, "%s line=%d stage=%s\n", diagnostic, sourceErr.Line, sourceErr.Stage)
	} else {
		fmt.Fprintln(errOut, diagnostic)
	}
	return code
}

func closedDescriptor(err error) bool {
	return errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF)
}
