package tools

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func FuzzReadArtifactPath(f *testing.F) {
	root := f.TempDir()
	outside := f.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("safe fixture\n"), 0600); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "sentinel.txt"), []byte("OUTSIDE_SENTINEL"), 0600); err != nil {
		f.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		f.Fatal(err)
	}
	reader, err := NewArtifactReader(root, ArtifactLimit)
	if err != nil {
		f.Fatal(err)
	}
	defer reader.Close()
	for _, s := range []string{"file.txt", "../sentinel.txt", "/synthetic-absolute", "", "escape/sentinel.txt", "a\\b", "."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		data, err := reader.Read(context.Background(), name)
		if err != nil {
			return
		}
		if len(data) > 65536 || bytes.Contains(data, []byte("OUTSIDE_SENTINEL")) || !bytes.Equal(data, []byte("safe fixture\n")) {
			t.Fatal("root/size/content invariant")
		}
		file, _, err := reader.OpenRegular(context.Background(), name)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			t.Fatal("not regular")
		}
	})
}
