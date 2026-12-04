package main

import (
	"fmt"
	"runtime"
)

func statusLine(goos, goarch string) string {
	return fmt.Sprintf("standcheck: ready (%s/%s)", goos, goarch)
}

func main() {
	fmt.Println(statusLine(runtime.GOOS, runtime.GOARCH))
	fmt.Println("toolchain:", runtime.Version())
}
