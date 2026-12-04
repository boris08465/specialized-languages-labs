package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"time"

	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/control"
	"example.org/auguard/internal/events"
	"example.org/auguard/internal/observe"
	"example.org/auguard/internal/tools"
)

type Ingestor interface {
	Ingest(context.Context, events.Event) (events.Decision, error)
}
type Readiness interface{ Ping(context.Context) error }
type EventRecorder interface {
	RecordEvent(context.Context, string, string, events.Event, events.Decision) error
}
type Server struct {
	Ingestor  Ingestor
	Readiness Readiness
	Recorder  EventRecorder
	Logger    *slog.Logger
	random    io.Reader
	Records   []authn.TokenRecord
	Reader    *tools.ArtifactReader
	Hasher    *tools.HashArtifact
	Controls  control.Backend
}
type requestIDKey struct{}
type runIDKey struct{}

func RunID(ctx context.Context) string     { id, _ := ctx.Value(runIDKey{}).(string); return id }
func RequestID(ctx context.Context) string { id, _ := ctx.Value(requestIDKey{}).(string); return id }
func WriteProblem(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func method(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method == want {
		return true
	}
	w.Header().Set("Allow", want)
	WriteProblem(w, 405, "method_not_allowed")
	return false
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if method(w, r, http.MethodGet) {
			writeJSON(w, 200, map[string]string{"status": "alive"})
		}
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, http.MethodGet) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		defer cancel()
		if s.Readiness == nil || s.Readiness.Ping(ctx) != nil {
			writeJSON(w, 503, map[string]string{"status": "not_ready"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ready"})
	})
	protected := http.NewServeMux()
	protected.HandleFunc("/v1/events", s.ingest)
	protected.HandleFunc("/v1/tools/read_artifact", s.readTool)
	protected.HandleFunc("/v1/tools/hash_artifact", s.readTool)
	protected.HandleFunc("/v1/tools/mark_reviewed", s.markReviewed)
	protected.HandleFunc("/v1/approvals", s.createApproval)
	protected.HandleFunc("/v1/approvals/", s.approvalAction)
	protected.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { WriteProblem(w, 404, "not_found") })
	mux.Handle("/v1/", authn.Middleware(s.Records, protected))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { WriteProblem(w, 404, "not_found") })
	return s.withRequestID(mux)
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	p, ok := principal(w, r)
	if !ok {
		return
	}
	if p.Role != authn.Operator && p.Role != authn.Administrator {
		WriteProblem(w, 403, "forbidden")
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		WriteProblem(w, 415, "json_required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			WriteProblem(w, 413, "body_too_large")
		} else {
			WriteProblem(w, 400, "bad_body")
		}
		return
	}
	ev, err := decodeEvent(raw, 1<<20)
	if err != nil {
		if errors.Is(err, events.ErrInvalidEvent) {
			WriteProblem(w, 422, "invalid_event")
		} else {
			WriteProblem(w, 400, "bad_json")
		}
		return
	}
	if s.Ingestor == nil {
		WriteProblem(w, 500, "processing_failed")
		return
	}
	runID, err := observe.NewRunID()
	if err != nil {
		WriteProblem(w, 503, "run_id_unavailable")
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), runIDKey{}, runID))
	w.Header().Set("X-Run-ID", runID)
	if s.Logger != nil {
		s.Logger.With("request_id", RequestID(r.Context()), "run_id", runID).Info("pipeline_start")
	}
	d, err := s.Ingestor.Ingest(r.Context(), ev)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			WriteProblem(w, 408, "request_canceled")
		} else if errors.Is(err, context.DeadlineExceeded) {
			WriteProblem(w, 504, "request_deadline")
		} else {
			WriteProblem(w, 500, "processing_failed")
		}
		return
	}
	if s.Recorder != nil {
		if err := s.Recorder.RecordEvent(r.Context(), RequestID(r.Context()), p.ActorID, ev, d); err != nil {
			if errors.Is(err, control.ErrConflict) {
				WriteProblem(w, 409, "event_conflict")
			} else {
				WriteProblem(w, 500, "storage_failed")
			}
			return
		}
	}
	s.logTool(r, p, "ingest", "allowed", "")
	writeJSON(w, 200, d)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(p)
}

func (s *Server) withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reader := s.random
		if reader == nil {
			reader = rand.Reader
		}
		var raw [16]byte
		if _, err := io.ReadFull(reader, raw[:]); err != nil {
			WriteProblem(w, 503, "request_id_unavailable")
			return
		}
		id := hex.EncodeToString(raw[:])
		w.Header().Set("X-Request-ID", id)
		r = r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id))
		record := &statusWriter{ResponseWriter: w}
		start := time.Now()
		next.ServeHTTP(record, r)
		if s.Logger != nil {
			s.Logger.Info("request", "request_id", id, "route", safeRoute(r.URL.Path), "status", record.status, "category", errorCategory(record.status), "run_id", record.Header().Get("X-Run-ID"), "duration_ms", time.Since(start).Milliseconds())
		}
	})
}

// Unknown paths are not copied into logs, because a path may itself be payload.
func safeRoute(path string) string {
	switch path {
	case "/healthz", "/readyz", "/v1/events":
		return path
	}
	return "unmatched"
}

func NewHTTPServer(ctx context.Context, addr string, handler http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
}

func errorCategory(status int) string {
	switch {
	case status < 400:
		return "ok"
	case status == 400 || status == 413 || status == 415 || status == 422:
		return "bad_json"
	case status == 401 || status == 403:
		return "denied"
	case status == 408 || status == 504:
		return "timeout"
	case status == 503:
		return "db_unavailable"
	default:
		return "internal"
	}
}
