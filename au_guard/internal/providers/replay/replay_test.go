package replay_test

import (
	"context"
	"errors"
	"example.org/auguard/internal/providers"
	"example.org/auguard/internal/providers/replay"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestFixtures(t *testing.T) {
	t.Setenv("AU_GUARD_API_KEY", "unused-secret")
	f, e := os.Open("../../../testdata/model-responses/lab14.jsonl")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	c, e := replay.Load(f)
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{"plain", "lookup", "refusal"} {
		a, _ := replay.New(c, id)
		b, _ := replay.New(c, id)
		x, e := a.Complete(context.Background(), providers.Request{})
		y, _ := b.Complete(context.Background(), providers.Request{})
		if e != nil || !reflect.DeepEqual(x, y) {
			t.Fatal(id, e)
		}
		if id == "lookup" && (x.ToolCall.ID != "fx-2" || x.ToolCall.Name != "read_artifact" || string(x.ToolCall.Arguments) != `{"path":"reports/day1.txt"}`) {
			t.Fatal(x)
		}
		if id == "plain" && x.Text != "Найдены два события." {
			t.Fatal(x)
		}
		if id == "refusal" && (x.Kind != "refusal" || x.ToolCall != nil) {
			t.Fatal(x)
		}
		if _, e = a.Complete(context.Background(), providers.Request{}); !errors.Is(e, replay.ErrExhausted) {
			t.Fatal(e)
		}
	}
	if _, e := replay.New(c, "missing"); !errors.Is(e, replay.ErrUnknown) {
		t.Fatal(e)
	}
	for _, s := range []string{`{"case":"x","responses":[],"unknown":1}`, `{} {}`, strings.Repeat("x", 65537)} {
		if _, e := replay.Load(strings.NewReader(s)); e == nil {
			t.Fatal("accepted malformed fixture")
		}
	}
}
