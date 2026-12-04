package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"example.org/auguard/internal/events"
	"example.org/auguard/internal/tools"
)

func run() int {
	r, err := tools.NewArtifactReader("testdata/artifacts", tools.ArtifactLimit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artifact_demo_failed")
		return 4
	}
	defer r.Close()
	event := events.Event{ID: "demo_1", Kind: "auth", Artifact: "alpha.txt"}
	if event.Validate() != nil {
		return 3
	}
	report, err := r.ReadEntry(context.Background(), event.Artifact)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artifact_read_failed")
		return 4
	}
	report.EventID = "demo_1"
	if err := r.WriteReport(report); err != nil {
		fmt.Fprintln(os.Stderr, "artifact_report_failed")
		return 4
	}
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		return 4
	}
	return 0
}
func main() { os.Exit(run()) }
