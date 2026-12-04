package config

import (
	"os"
	"path/filepath"
	"strings"
)

// ArtifactRoot validates trusted bootstrap configuration, never tool arguments.
func ArtifactRoot(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", ErrInvalidConfig
	}
	abs, e := filepath.Abs(name)
	if e != nil {
		return "", ErrInvalidConfig
	}
	info, e := os.Stat(abs)
	if e != nil || !info.IsDir() {
		return "", ErrInvalidConfig
	}
	return abs, nil
}
