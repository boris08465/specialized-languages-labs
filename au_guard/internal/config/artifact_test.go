package config_test

import (
	"example.org/auguard/internal/config"
	"os"
	"path/filepath"
	"testing"
)

func TestArtifactRootBootstrap(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	os.WriteFile(file, []byte("fixture"), 0600)
	for _, path := range []string{"", file, filepath.Join(dir, "missing"), "x\x00y"} {
		if _, e := config.ArtifactRoot(path); e == nil {
			t.Fatal("accepted invalid bootstrap root")
		}
	}
	if abs, e := config.ArtifactRoot(dir); e != nil || abs != dir {
		t.Fatal(abs, e)
	}
}
