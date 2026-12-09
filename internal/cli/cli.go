package cli

import (
	"flag"
	"fmt"
	"io"
)

// Run handles the Concord command line and returns its exit status.
func Run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("concord", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintln(stdout, "concord [-h | --help]")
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
