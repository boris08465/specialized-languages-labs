package pipeline_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.org/auguard/internal/events"
	"example.org/auguard/internal/pipeline"
)

type sourceFunc func(context.Context) (events.Event, error)

func (f sourceFunc) Next(ctx context.Context) (events.Event, error) { return f(ctx) }

type handlerFunc func(context.Context, events.Event) (events.Decision, error)

func (f handlerFunc) Handle(ctx context.Context, e events.Event) (events.Decision, error) {
	return f(ctx, e)
}

func poolEvents(n int) []events.Event {
	items := make([]events.Event, n)
	for i := range items {
		items[i] = events.Event{ID: fmt.Sprintf("e%04d", i), Kind: "auth", Severity: 2}
	}
	return items
}

func awaitSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("synchronization signal not received")
	}
}

type poolOutcome struct {
	stats pipeline.Stats
	err   error
}

func awaitPool(t *testing.T, ch <-chan poolOutcome) poolOutcome {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(time.Second):
		t.Fatal("Process did not return after cancellation")
		return poolOutcome{}
	}
}

func TestPoolStats(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var output []events.Decision
	stats, err := pipeline.Process(ctx, pipeline.NewSliceSource(poolEvents(10)), pipeline.RuleHandler{}, 4, 2,
		func(d events.Decision) error { output = append(output, d); return nil })
	if err != nil || stats.Read != 10 || stats.Succeeded != 10 || stats.Rejected != 0 || stats.Failed != 0 || len(output) != 10 || stats.MaxActive < 1 || stats.MaxActive > 4 {
		t.Fatalf("stats=%+v output=%d err=%v", stats, len(output), err)
	}
	for i, d := range output {
		if d.EventID != fmt.Sprintf("e%04d", i) {
			t.Fatalf("out of order at %d: %+v", i, d)
		}
	}
	t.Logf("workers=4 queue=2 stats=%+v", stats)
}

func TestPoolInvalidArguments(t *testing.T) {
	source := pipeline.NewSliceSource(nil)
	var nilSource *pipeline.SliceSource
	for _, tt := range []struct {
		src     pipeline.EventSource
		handler pipeline.EventHandler
		w, q    int
		emit    func(events.Decision) error
	}{
		{nil, pipeline.RuleHandler{}, 1, 1, func(events.Decision) error { return nil }},
		{nilSource, pipeline.RuleHandler{}, 1, 1, func(events.Decision) error { return nil }},
		{source, nil, 1, 1, func(events.Decision) error { return nil }},
		{source, pipeline.RuleHandler{}, 0, 1, func(events.Decision) error { return nil }},
		{source, pipeline.RuleHandler{}, 17, 1, func(events.Decision) error { return nil }},
		{source, pipeline.RuleHandler{}, 1, 0, func(events.Decision) error { return nil }},
		{source, pipeline.RuleHandler{}, 1, 65, func(events.Decision) error { return nil }},
		{source, pipeline.RuleHandler{}, 1, 1, nil},
	} {
		if _, err := pipeline.Process(context.Background(), tt.src, tt.handler, tt.w, tt.q, tt.emit); !errors.Is(err, pipeline.ErrInvalidPool) {
			t.Fatalf("invalid arguments accepted: %v", err)
		}
	}
}

func TestPoolBackpressure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	release := make(chan struct{})
	later := make(chan struct{}, 4)
	var reads atomic.Int64
	var released atomic.Bool
	items := poolEvents(12)
	errAhead := errors.New("source read beyond workers+queue before index 0 released")
	source := sourceFunc(func(ctx context.Context) (events.Event, error) {
		i := int(reads.Load())
		if i == len(items) {
			return events.Event{}, io.EOF
		}
		if i >= 5 && !released.Load() {
			return events.Event{}, errAhead
		}
		reads.Add(1)
		return items[i], nil
	})
	handler := handlerFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		if e.ID == items[0].ID {
			select {
			case <-release:
			case <-ctx.Done():
				return events.Decision{}, ctx.Err()
			}
		} else if !released.Load() {
			later <- struct{}{}
		}
		return (pipeline.RuleHandler{}).Handle(ctx, e)
	})
	var output []events.Decision
	done := make(chan poolOutcome, 1)
	go func() {
		s, e := pipeline.Process(ctx, source, handler, 3, 2, func(d events.Decision) error { output = append(output, d); return nil })
		done <- poolOutcome{s, e}
	}()
	for i := 0; i < 4; i++ {
		awaitSignal(t, later)
	}
	if got := reads.Load(); got != 5 {
		t.Fatalf("read-ahead=%d, want exactly workers+queue=5", got)
	}
	released.Store(true)
	close(release)
	r := awaitPool(t, done)
	if r.err != nil || r.stats.Read != 12 || r.stats.Succeeded != 12 {
		t.Fatalf("%+v %v", r.stats, r.err)
	}
	for i, d := range output {
		if d.EventID != items[i].ID {
			t.Fatal("reorder lost input order")
		}
	}
	t.Log("index 0 blocked: successful Next=5; in-flight <= workers+queue=5; ordered output=12")
}

func TestPoolReverseCompletion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	items := poolEvents(3)
	gates := []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	started := make(chan struct{}, 3)
	finished := make(chan string, 3)
	handler := handlerFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		index := int(e.ID[4] - '0')
		started <- struct{}{}
		select {
		case <-gates[index]:
		case <-ctx.Done():
			return events.Decision{}, ctx.Err()
		}
		finished <- e.ID
		return (pipeline.RuleHandler{}).Handle(ctx, e)
	})
	var output []string
	done := make(chan poolOutcome, 1)
	go func() {
		s, e := pipeline.Process(ctx, pipeline.NewSliceSource(items), handler, 3, 1, func(d events.Decision) error { output = append(output, d.EventID); return nil })
		done <- poolOutcome{s, e}
	}()
	for i := 0; i < 3; i++ {
		awaitSignal(t, started)
	}
	for i := 2; i >= 0; i-- {
		close(gates[i])
		select {
		case id := <-finished:
			if id != items[i].ID {
				t.Fatal(id)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	r := awaitPool(t, done)
	if r.err != nil || len(output) != 3 || r.stats.MaxActive != 3 {
		t.Fatalf("%+v %v output=%v", r.stats, r.err, output)
	}
	for i, id := range output {
		if id != items[i].ID {
			t.Fatal(output)
		}
	}
	t.Logf("completion: 2,1,0; emission: %v; MaxActive=%d", output, r.stats.MaxActive)
}

func TestPoolCanceledBeforeStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, e := pipeline.Process(ctx, pipeline.NewSliceSource(poolEvents(2)), pipeline.RuleHandler{}, 1, 1, func(events.Decision) error { t.Fatal("emit after cancel"); return nil })
	if !errors.Is(e, context.Canceled) || s != (pipeline.Stats{}) {
		t.Fatalf("%+v %v", s, e)
	}
}

func TestPoolCancellationWhileBackpressured(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := make(chan struct{}, 1)
	full := make(chan struct{})
	var reads atomic.Int64
	var active atomic.Int64
	source := sourceFunc(func(ctx context.Context) (events.Event, error) {
		n := reads.Add(1)
		if n == 2 {
			close(full)
		}
		return events.Event{ID: fmt.Sprintf("e%d", n), Kind: "auth"}, nil
	})
	handler := handlerFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		active.Add(1)
		defer active.Add(-1)
		started <- struct{}{}
		<-ctx.Done()
		return events.Decision{}, ctx.Err()
	})
	done := make(chan poolOutcome, 1)
	go func() {
		s, e := pipeline.Process(ctx, source, handler, 1, 1, func(events.Decision) error { return nil })
		done <- poolOutcome{s, e}
	}()
	awaitSignal(t, started)
	awaitSignal(t, full)
	cancel()
	r := awaitPool(t, done)
	if !errors.Is(r.err, context.Canceled) || r.stats.Failed != 0 || active.Load() != 0 || reads.Load() > 2 {
		t.Fatalf("%+v %v active=%d reads=%d", r.stats, r.err, active.Load(), reads.Load())
	}
}

func TestPoolCancellationDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var active atomic.Int64
	handler := handlerFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		active.Add(1)
		defer active.Add(-1)
		<-ctx.Done()
		return events.Decision{}, ctx.Err()
	})
	start := time.Now()
	s, e := pipeline.Process(ctx, pipeline.NewSliceSource(poolEvents(10)), handler, 3, 2, func(events.Decision) error { return nil })
	if !errors.Is(e, context.DeadlineExceeded) || s.Failed != 0 || active.Load() != 0 {
		t.Fatalf("%+v %v active=%d", s, e, active.Load())
	}
	t.Logf("deadline=100ms returned=%s active_after_return=%d", time.Since(start), active.Load())
}

func TestPoolSinkFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cause := errors.New("synthetic sink failure")
	var calls int
	s, e := pipeline.Process(ctx, pipeline.NewSliceSource(poolEvents(20)), pipeline.RuleHandler{}, 3, 2, func(events.Decision) error {
		calls++
		if calls == 2 {
			return cause
		}
		return nil
	})
	if !errors.Is(e, cause) || s.Failed != 1 || s.Succeeded != 1 || calls != 2 {
		t.Fatalf("%+v %v calls=%d", s, e, calls)
	}
	t.Logf("sink failed: %+v; emit calls=%d", s, calls)
}

func TestPoolSourceErrors(t *testing.T) {
	for _, tt := range []struct {
		name             string
		err              error
		rejected, failed int
	}{
		{"rejected", fmt.Errorf("validation: %w", pipeline.ErrRejected), 1, 0},
		{"json", pipeline.ErrInvalidJSON, 0, 1},
		{"io", errors.New("synthetic IO"), 0, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			calls := 0
			source := sourceFunc(func(context.Context) (events.Event, error) {
				calls++
				if calls == 1 {
					return poolEvents(1)[0], nil
				}
				return events.Event{}, tt.err
			})
			s, e := pipeline.Process(ctx, source, pipeline.RuleHandler{}, 2, 1, func(events.Decision) error { return nil })
			if !errors.Is(e, tt.err) || s.Read != 1 || s.Rejected != tt.rejected || s.Failed != tt.failed {
				t.Fatalf("%+v %v", s, e)
			}
			t.Logf("source %s: %+v", tt.name, s)
		})
	}
}

func TestPoolHandlerFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cause := errors.New("primary handler error")
	handler := handlerFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		if e.ID == "e0000" {
			return events.Decision{}, cause
		}
		<-ctx.Done()
		return events.Decision{}, ctx.Err()
	})
	s, e := pipeline.Process(ctx, pipeline.NewSliceSource(poolEvents(10)), handler, 3, 2, func(events.Decision) error { return nil })
	if !errors.Is(e, cause) || s.Failed != 1 {
		t.Fatalf("primary error lost: %+v %v", s, e)
	}
}

func TestPoolHandlerCancelsCaller(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	handler := handlerFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		cancel()
		return events.Decision{}, ctx.Err()
	})
	s, e := pipeline.Process(ctx, pipeline.NewSliceSource(poolEvents(10)), handler, 3, 2, func(events.Decision) error { return nil })
	if !errors.Is(e, context.Canceled) || s.Failed != 0 {
		t.Fatalf("%+v %v", s, e)
	}
}

func TestPoolValidationSource(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	source := pipeline.NewJSONLSource(strings.NewReader(jsonEvent+"\n"+`{"id":"bad","kind":"auth","severity":11}`), 65536, 1000)
	s, e := pipeline.Process(ctx, source, pipeline.RuleHandler{}, 2, 1, func(events.Decision) error { return nil })
	var fieldErr *events.ValidationError
	if s.Read != 1 || s.Rejected != 1 || s.Failed != 0 || !errors.Is(e, pipeline.ErrRejected) || !errors.Is(e, events.ErrInvalidEvent) || !errors.As(e, &fieldErr) || fieldErr.Field != "severity" {
		t.Fatalf("%+v %v", s, e)
	}
	t.Logf("validation source: %+v; errors.Is(ErrRejected)=true; field=%s", s, fieldErr.Field)
}

func TestPoolStress500(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	count := 0
	s, e := pipeline.Process(ctx, pipeline.NewSliceSource(poolEvents(500)), pipeline.RuleHandler{}, 8, 1, func(d events.Decision) error {
		want := fmt.Sprintf("e%04d", count)
		if d.EventID != want {
			return fmt.Errorf("order: got %s want %s", d.EventID, want)
		}
		count++
		return nil
	})
	if e != nil || s.Read != 500 || s.Succeeded != 500 || s.Failed != 0 || s.Rejected != 0 || s.MaxActive > 8 || count != 500 {
		t.Fatalf("%+v %v count=%d", s, e, count)
	}
	t.Logf("workers=8 queue=1 events=500: %+v", s)
}

func TestPoolPreCanceled100(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	var calls atomic.Int64
	source := sourceFunc(func(context.Context) (events.Event, error) { calls.Add(1); return events.Event{}, io.EOF })
	handler := handlerFunc(func(context.Context, events.Event) (events.Decision, error) {
		calls.Add(1)
		return events.Decision{}, nil
	})
	for i := 0; i < 100; i++ {
		s, e := pipeline.Process(ctx, source, handler, 8, 1, func(events.Decision) error { calls.Add(1); return nil })
		if !errors.Is(e, context.Canceled) || s != (pipeline.Stats{}) {
			t.Fatalf("iteration %d: %+v %v", i, s, e)
		}
	}
	if calls.Load() != 0 || time.Since(start) > time.Second {
		t.Fatalf("calls=%d elapsed=%s", calls.Load(), time.Since(start))
	}
	t.Log("100 pre-canceled calls: no source/handler/emit executed")
}

func TestPoolJoinsWorkers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := make(chan struct{}, 4)
	exited := make(chan struct{}, 4)
	handler := handlerFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		started <- struct{}{}
		defer func() { exited <- struct{}{} }()
		<-ctx.Done()
		return events.Decision{}, ctx.Err()
	})
	done := make(chan poolOutcome, 1)
	go func() {
		s, e := pipeline.Process(ctx, pipeline.NewSliceSource(poolEvents(20)), handler, 4, 1, func(events.Decision) error { return nil })
		done <- poolOutcome{s, e}
	}()
	for i := 0; i < 4; i++ {
		awaitSignal(t, started)
	}
	cancel()
	r := awaitPool(t, done)
	if !errors.Is(r.err, context.Canceled) {
		t.Fatal(r.err)
	}
	if len(exited) != 4 {
		t.Fatalf("Process returned before all workers exited: %d/4", len(exited))
	}
	t.Log("Process returned only after all 4 managed handlers exited")
}

func TestPoolKeepsPrimaryBeforeCleanupCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cause := errors.New("primary sink failure before cleanup cancellation")
	started := make(chan struct{})
	handler := handlerFunc(func(ctx context.Context, e events.Event) (events.Decision, error) {
		if e.ID == "e0000" {
			select {
			case <-started:
			case <-ctx.Done():
				return events.Decision{}, ctx.Err()
			}
			return (pipeline.RuleHandler{}).Handle(ctx, e)
		}
		if e.ID == "e0001" {
			close(started)
		}
		<-ctx.Done()
		cancel()
		return events.Decision{}, ctx.Err()
	})
	s, e := pipeline.Process(ctx, pipeline.NewSliceSource(poolEvents(10)), handler, 2, 1, func(events.Decision) error { return cause })
	if !errors.Is(e, cause) || s.Failed != 1 {
		t.Fatalf("primary cause replaced by cleanup cancellation: %+v %v", s, e)
	}
}
