package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
)

// Run handles the Concord command line and returns its exit status.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "serve" {
		return serve(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "worker" {
		return worker(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "defectdojo" {
		return defectdojoSync(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "audit" {
		return audit(ctx, args[1:], stdout, stderr)
	}
	flags := flag.NewFlagSet("concord", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintln(stdout, "concord [-h | --help] | concord serve [--listen address] | concord worker | concord audit verify | concord defectdojo sync")
	}
	switch err := flags.Parse(args); err {
	case flag.ErrHelp:
		return 0
	case nil:
		if flags.NArg() == 0 {
			flags.Usage()
			return 0
		}
		fmt.Fprintf(stderr, "Unknown command %q\n", flags.Arg(0))
	}
	return 2
}
