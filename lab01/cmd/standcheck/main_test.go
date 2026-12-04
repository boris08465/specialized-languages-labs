package main

import "testing"

func TestStatusLine(t *testing.T) {
	tests := []struct {
		name   string
		goos   string
		goarch string
		want   string
	}{
		{"linux_amd64", "linux", "amd64", "standcheck: ready (linux/amd64)"},
		{"linux_arm64", "linux", "arm64", "standcheck: ready (linux/arm64)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := statusLine(tt.goos, tt.goarch)
			if got != tt.want {
				t.Fatalf("statusLine(%q, %q) = %q, want %q", tt.goos, tt.goarch, got, tt.want)
			}
		})
	}
}
