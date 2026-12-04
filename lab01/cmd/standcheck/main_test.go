package main

import "testing"

func TestStatusLine(t *testing.T) {
	got := statusLine("linux", "amd64")
	want := "standcheck: ready (linux/amd64)"
	if got != want {
		t.Fatalf("statusLine() = %q, want %q", got, want)
	}
}
