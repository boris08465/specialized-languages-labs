package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/events"
	"io"
	"unicode/utf8"
)

var ErrBadJSON = errors.New("bad JSON")
var ErrBodyTooLarge = errors.New("body too large")

func decodeEvent(raw []byte, max int) (events.Event, error) {
	if len(raw) > max {
		return events.Event{}, ErrBodyTooLarge
	}
	if !utf8.Valid(raw) {
		return events.Event{}, ErrBadJSON
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var ev events.Event
	if err := dec.Decode(&ev); err != nil {
		return events.Event{}, ErrBadJSON
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return events.Event{}, ErrBadJSON
	}
	if err := ev.Validate(); err != nil {
		return events.Event{}, err
	}
	return ev, nil
}
