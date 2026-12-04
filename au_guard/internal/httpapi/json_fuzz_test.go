package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
	"unicode/utf8"
)

func FuzzEventDecode(f *testing.F) {
	f.Add([]byte(`{"id":"evt-1","kind":"auth","severity":1,"message":"ok"}`))
	f.Add([]byte{})
	f.Add([]byte(`{"id":"e","kind":"auth","extra":1}`))
	f.Add([]byte(`{} {}`))
	f.Add(bytes.Repeat([]byte("x"), (1<<20)+1))
	f.Add(append([]byte(`{"id":"evt-1","kind":"auth","message":"`), append([]byte{255}, []byte(`"}`)...)...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		ev, err := decodeEvent(raw, 1<<20)
		if err != nil {
			return
		}
		if !utf8.Valid(raw) {
			t.Fatal("accepted invalid UTF-8")
		}
		if err := ev.Validate(); err != nil {
			t.Fatal(err)
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		var x any
		if d.Decode(&x) != nil || d.Decode(&x) != io.EOF {
			t.Fatal("accepted trailing JSON")
		}
	})
}
func BenchmarkDecodeEvent(b *testing.B) {
	raw := []byte(`{"id":"evt-1","kind":"auth","severity":1,"message":"fixed synthetic benchmark"}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := decodeEvent(raw, 1<<20); err != nil {
			b.Fatal(err)
		}
	}
}
