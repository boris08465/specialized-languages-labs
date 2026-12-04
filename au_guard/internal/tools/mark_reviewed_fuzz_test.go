package tools

import (
	"strings"
	"testing"
)

func FuzzMarkReviewedArgs(f *testing.F) {
	for _, s := range []string{`{"event_id":"evt-1","resolution_code":"investigated"}`, `{}`, `[]`, `{"unknown":true}`, `{"event_id":"` + strings.Repeat("a", 300) + `","resolution_code":"follow_up"}`, `{"event_id":"\q"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		args, hash, err := DecodeMarkReviewed(raw)
		if err != nil {
			return
		}
		want, err := HashMarkReviewedArgs(args)
		if err != nil || hash != want {
			t.Fatal("accepted invalid arguments")
		}
	})
}
