package cli

import (
	"encoding/json"
	"example.org/auguard/internal/authn"
	"flag"
	"fmt"
	"io"
)

func runToken(args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] != "init" {
		fmt.Fprintln(errOut, "ERR_ARGUMENTS")
		return 2
	}
	flags := flag.NewFlagSet("token init", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("out-dir", "", "private token directory")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *dir == "" {
		fmt.Fprintln(errOut, "ERR_ARGUMENTS")
		return 2
	}
	cfg, err := authn.InitTokens(*dir)
	if err != nil {
		fmt.Fprintln(errOut, "ERR_TOKEN_SETUP")
		return 4
	}
	if json.NewEncoder(out).Encode(cfg) != nil {
		return 4
	}
	return 0
}
