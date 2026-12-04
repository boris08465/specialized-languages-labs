package replay

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/providers"
	"io"
	"sync"
)

var ErrUnknown = errors.New("unknown replay case")
var ErrExhausted = errors.New("replay exhausted")

type Fixture struct {
	Case      string               `json:"case"`
	Responses []providers.Response `json:"responses"`
}
type Corpus map[string][]providers.Response

func Load(r io.Reader) (Corpus, error) {
	c := Corpus{}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 65538)
	for s.Scan() {
		var f Fixture
		if providers.DecodeOne(s.Bytes(), &f, 65536) != nil || f.Case == "" || len(f.Responses) == 0 {
			return nil, providers.ErrInvalidResponse
		}
		if _, ok := c[f.Case]; ok {
			return nil, providers.ErrInvalidResponse
		}
		for _, v := range f.Responses {
			if e := providers.ValidateResponse(v); e != nil {
				return nil, e
			}
		}
		c[f.Case] = f.Responses
	}
	if s.Err() != nil {
		return nil, providers.ErrInvalidResponse
	}
	return c, nil
}

type Model struct {
	mu        sync.Mutex
	responses []providers.Response
	next      int
}

func New(c Corpus, id string) (*Model, error) {
	rs, ok := c[id]
	if !ok {
		return nil, ErrUnknown
	}
	raw, _ := json.Marshal(rs)
	var owned []providers.Response
	_ = json.Unmarshal(raw, &owned)
	return &Model{responses: owned}, nil
}
func (m *Model) Complete(ctx context.Context, _ providers.Request) (providers.Response, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return providers.Response{}, e
	}
	if m.next >= len(m.responses) {
		return providers.Response{}, ErrExhausted
	}
	v := m.responses[m.next]
	m.next++
	raw, _ := json.Marshal(v)
	var copy providers.Response
	_ = json.Unmarshal(raw, &copy)
	return copy, nil
}
