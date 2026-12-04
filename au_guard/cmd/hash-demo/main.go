package main

import (
	"context"
	"encoding/json"
	"example.org/auguard/internal/events"
	"example.org/auguard/internal/tools"
	"fmt"
	"os"
)

func run() int {
	event := events.Event{ID: "demo_1", Kind: "auth", Artifact: "alpha.txt"}
	if event.Validate() != nil {
		return 3
	}
	reader, err := tools.NewArtifactReader("testdata/artifacts", tools.ArtifactLimit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hash_setup_failed")
		return 4
	}
	defer reader.Close()
	if err := reader.WriteReport(tools.ArtifactReport{EventID: event.ID, Artifact: event.Artifact, Status: "pending"}); err != nil {
		return 4
	}
	hash, err := tools.NewHashArtifact(reader, tools.DefaultHashConfig())
	if err != nil {
		return 4
	}
	result, err := hash.Run(context.Background(), event.Artifact)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hash_failed")
		return 4
	}
	if err := reader.UpdateHashReport(result); err != nil {
		return 4
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		return 4
	}
	return 0
}
func main() { os.Exit(run()) }
