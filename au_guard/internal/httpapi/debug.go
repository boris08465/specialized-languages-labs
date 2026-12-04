package httpapi

import (
	"context"
	"net/http"
	"net/http/pprof"
)

func DebugHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return mux
}
func NewDebugServer(ctx context.Context, addr string) *http.Server {
	return NewHTTPServer(ctx, addr, DebugHandler())
}
