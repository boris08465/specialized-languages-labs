package main

import (
	"context"
	"os"

	"example.org/auguard/internal/cli"
)

func run() int {
	return cli.Run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
}

func main() { os.Exit(run()) }
