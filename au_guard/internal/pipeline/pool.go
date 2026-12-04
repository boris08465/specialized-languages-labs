package pipeline

import (
	"context"
	"errors"
	"io"
	"reflect"
	"sync"
	"sync/atomic"

	"example.org/auguard/internal/events"
)

var ErrInvalidPool = errors.New("invalid pool configuration")

// ProcessError carries the first observed cause, before cleanup cancellation.
type ProcessError struct{ Cause error }

func (e *ProcessError) Error() string { return "process: " + e.Cause.Error() }
func (e *ProcessError) Unwrap() error { return e.Cause }

type job struct {
	index int
	event events.Event
}

type result struct {
	index    int
	decision events.Decision
	err      error
}

type Stats struct {
	Read, Succeeded, Rejected, Failed int
	MaxActive                         int
}

type producerSummary struct{ Read, Rejected int }

// Process owns its goroutines and channels. Source and handler must cooperate
// with cancellation. emit is called only by this coordinator, in input order.
func Process(parent context.Context, src EventSource, handler EventHandler,
	workers, queue int, emit func(events.Decision) error) (Stats, error) {
	if nilDependency(src) || nilDependency(handler) || emit == nil ||
		workers < 1 || workers > 16 || queue < 1 || queue > 64 {
		return Stats{}, ErrInvalidPool
	}
	if err := parent.Err(); err != nil {
		return Stats{}, err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	jobs := make(chan job, queue)
	results := make(chan result, workers)
	permits := make(chan struct{}, workers+queue)
	firstErr := make(chan error, 1)
	var firstOnce sync.Once
	fail := func(err error) {
		if err == nil {
			return
		}
		// Internal cancellation must never overwrite the error that caused it.
		if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			return
		}
		firstOnce.Do(func() {
			// Closing owned I/O after caller cancellation may surface as an fd error.
			if parent.Err() != nil {
				err = parent.Err()
			}
			firstErr <- err
			cancel()
		})
	}
	summaries := make(chan producerSummary, 1)
	producerDone := make(chan struct{})
	go func() {
		var summary producerSummary
		defer close(producerDone)
		defer func() { close(jobs); summaries <- summary }()
		index := 0
		for {
			if ctx.Err() != nil {
				return
			}
			select {
			case permits <- struct{}{}:
			case <-ctx.Done():
				return
			}
			if ctx.Err() != nil {
				<-permits
				return
			}
			event, err := src.Next(ctx)
			if err != nil {
				<-permits
				if errors.Is(err, io.EOF) {
					return
				}
				if errors.Is(err, ErrRejected) {
					summary.Rejected++
				}
				fail(err)
				return
			}
			summary.Read++
			select {
			case jobs <- job{index: index, event: event}:
				index++
			case <-ctx.Done():
				<-permits
				return
			}
		}
	}()
	var active, peak atomic.Int64
	var workersWG sync.WaitGroup
	workersWG.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer workersWG.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				var task job
				select {
				case <-ctx.Done():
					return
				case next, ok := <-jobs:
					if !ok {
						return
					}
					task = next
				}
				if ctx.Err() != nil {
					return
				}
				current := active.Add(1)
				for old := peak.Load(); current > old; old = peak.Load() {
					if peak.CompareAndSwap(old, current) {
						break
					}
				}
				decision, err := handler.Handle(ctx, task.event)
				active.Add(-1)
				if err != nil {
					fail(err)
				}
				select {
				case results <- result{index: task.index, decision: decision, err: err}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	closerDone := make(chan struct{})
	go func() {
		workersWG.Wait()
		close(results)
		close(closerDone)
	}()
	stats := Stats{}
	pending := make(map[int]result)
	nextIndex := 0
	var primary error
	errorEvents := firstErr
	callerDone := parent.Done()
	releasePending := func() {
		for index := range pending {
			delete(pending, index)
			<-permits
		}
	}
	observeError := func() {
		select {
		case err := <-errorEvents:
			primary = err
			errorEvents = nil
		default:
		}
	}
	for results != nil {
		select {
		case err := <-errorEvents:
			primary = err
			errorEvents = nil
			releasePending()
		case <-callerDone:
			callerDone = nil
			cancel()
			releasePending()
		case item, ok := <-results:
			if !ok {
				results = nil
				break
			}
			if item.err != nil {
				fail(item.err)
			}
			observeError()
			if primary != nil || ctx.Err() != nil {
				<-permits
				releasePending()
				continue
			}
			pending[item.index] = item
			for {
				ready, exists := pending[nextIndex]
				if !exists {
					break
				}
				observeError()
				if primary != nil || ctx.Err() != nil {
					releasePending()
					break
				}
				err := emit(ready.decision)
				delete(pending, nextIndex)
				<-permits
				if err != nil {
					fail(err)
					observeError()
					releasePending()
					break
				}
				stats.Succeeded++
				nextIndex++
			}
		}
	}
	<-closerDone
	summary := <-summaries
	<-producerDone
	observeError()
	if primary == nil {
		primary = parent.Err()
	}
	stats.Read, stats.Rejected = summary.Read, summary.Rejected
	stats.MaxActive = int(peak.Load())
	if primary != nil && !errors.Is(primary, ErrRejected) &&
		(parent.Err() == nil || (!errors.Is(primary, context.Canceled) && !errors.Is(primary, context.DeadlineExceeded))) {
		stats.Failed = 1
	}
	if primary != nil {
		return stats, &ProcessError{Cause: primary}
	}
	return stats, nil
}

func nilDependency(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Interface, reflect.Slice, reflect.Chan:
		return v.IsNil()
	}
	return false
}
