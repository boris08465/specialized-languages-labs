package pipeline

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"example.org/auguard/internal/events"
)

var (
	ErrInvalidJSON  = errors.New("invalid JSON")
	ErrTrailingJSON = errors.New("trailing JSON")
	ErrLineTooLong  = errors.New("line too long")
	ErrMaxEvents    = errors.New("event limit exceeded")
)

// SourceError exposes only the line number and a static processing stage.
// The original cause remains available to errors.Is and errors.As.
type SourceError struct {
	Line  int
	Stage string
	Cause error
}

func (e *SourceError) Error() string {
	return fmt.Sprintf("line %d: %s", e.Line, e.Stage)
}

func (e *SourceError) Unwrap() error { return e.Cause }

type JSONLSource struct {
	scanner   *bufio.Scanner
	line      int
	count     int
	maxEvents int
}

func NewJSONLSource(in io.Reader, maxLineBytes, maxEvents int) *JSONLSource {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, min(4096, maxLineBytes+3)), maxLineBytes+3)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line := data[:i]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			if len(line) > maxLineBytes {
				return 0, nil, ErrLineTooLong
			}
			return i + 1, line, nil
		}
		if atEOF {
			if len(data) == 0 {
				return 0, nil, nil
			}
			if len(data) > maxLineBytes {
				return 0, nil, ErrLineTooLong
			}
			return len(data), data, nil
		}
		if len(data) > maxLineBytes+1 ||
			(len(data) > maxLineBytes && data[len(data)-1] != '\r') {
			return 0, nil, ErrLineTooLong
		}
		return 0, nil, nil
	})
	return &JSONLSource{scanner: scanner, maxEvents: maxEvents}
}

func (s *JSONLSource) Next(ctx context.Context) (events.Event, error) {
	if err := ctx.Err(); err != nil {
		return events.Event{}, err
	}
	if !s.scanner.Scan() {
		if err := s.scanner.Err(); err != nil {
			if errors.Is(err, bufio.ErrTooLong) {
				err = ErrLineTooLong
			}
			return events.Event{}, &SourceError{Line: s.line + 1, Stage: "read", Cause: err}
		}
		return events.Event{}, io.EOF
	}
	s.line++
	if s.count >= s.maxEvents {
		return events.Event{}, &SourceError{Line: s.line, Stage: "event_limit", Cause: ErrMaxEvents}
	}
	dec := json.NewDecoder(bytes.NewReader(s.scanner.Bytes()))
	dec.DisallowUnknownFields()
	var event events.Event
	if err := dec.Decode(&event); err != nil {
		// EOF inside a physical record is invalid JSON, not end of the stream.
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return events.Event{}, &SourceError{Line: s.line, Stage: "json", Cause: fmt.Errorf("%w: %w", ErrInvalidJSON, err)}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return events.Event{}, &SourceError{Line: s.line, Stage: "trailing_json", Cause: ErrTrailingJSON}
	}
	if err := event.Validate(); err != nil {
		return events.Event{}, &SourceError{Line: s.line, Stage: "validate", Cause: fmt.Errorf("%w: %w", ErrRejected, err)}
	}
	s.count++
	return event, nil
}

var _ EventSource = (*JSONLSource)(nil)
