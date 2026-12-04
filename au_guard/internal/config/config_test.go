package config_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"example.org/auguard/internal/config"
)

func TestDefault(t *testing.T) {
	got := config.Default()
	want := config.Config{Workers: 4, Queue: 8, MaxLineBytes: 65536,
		MaxEvents: 1000, Timeout: 5 * time.Second}
	if got != want {
		t.Fatalf("Default = %#v, want %#v", got, want)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestConfigBoundaries(t *testing.T) {
	fields := []struct {
		name string
		min  int
		max  int
		set  func(*config.Config, int)
	}{
		{"workers", 1, 16, func(c *config.Config, v int) { c.Workers = v }},
		{"queue", 1, 64, func(c *config.Config, v int) { c.Queue = v }},
		{"max_line_bytes", 128, 65536, func(c *config.Config, v int) { c.MaxLineBytes = v }},
		{"max_events", 1, 1000, func(c *config.Config, v int) { c.MaxEvents = v }},
	}
	for _, field := range fields {
		for _, v := range []int{field.min, field.max, field.min - 1, field.max + 1} {
			t.Run(fmt.Sprintf("%s_%d", field.name, v), func(t *testing.T) {
				c := config.Default()
				field.set(&c, v)
				checkConfig(t, c, v >= field.min && v <= field.max, field.name)
			})
		}
	}
	for _, tt := range []struct {
		value time.Duration
		valid bool
	}{
		{99 * time.Millisecond, false},
		{100 * time.Millisecond, true},
		{30 * time.Second, true},
		{30*time.Second + time.Nanosecond, false},
	} {
		t.Run("timeout_"+tt.value.String(), func(t *testing.T) {
			c := config.Default()
			c.Timeout = tt.value
			checkConfig(t, c, tt.valid, "timeout")
		})
	}
}

func checkConfig(t *testing.T, c config.Config, valid bool, field string) {
	t.Helper()
	err := c.Validate()
	if valid {
		if err != nil {
			t.Fatalf("valid boundary rejected: %v", err)
		}
		return
	}
	if !errors.Is(err, config.ErrInvalidConfig) {
		t.Fatalf("want ErrInvalidConfig, got %v", err)
	}
	if !strings.Contains(err.Error(), "config "+field+":") {
		t.Fatalf("error has no static field %s: %v", field, err)
	}
}
