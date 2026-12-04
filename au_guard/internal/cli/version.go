package cli

import (
	"encoding/json"
	"example.org/auguard/internal/buildinfo"
	"io"
	"runtime"
)

func runVersion(args []string, out io.Writer) int {
	if len(args) != 0 {
		return 2
	}
	value := struct {
		Version      string `json:"version"`
		Revision     string `json:"revision"`
		Go           string `json:"go"`
		Architecture string `json:"architecture"`
	}{buildinfo.Version, buildinfo.Revision, runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH}
	if json.NewEncoder(out).Encode(value) != nil {
		return 4
	}
	return 0
}
