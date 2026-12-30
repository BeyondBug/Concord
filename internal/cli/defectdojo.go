package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/BeyondBug/Concord/internal/defectdojo"
)

var repository = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)

const defectdojoUsage = "Usage: concord defectdojo sync --product ID --repository owner/name"

// defectdojoSync imports, triages and annotates one DefectDojo product's active findings.
func defectdojoSync(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "sync" {
		fmt.Fprintln(stderr, defectdojoUsage)
		return 2
	}
	flags := flag.NewFlagSet("concord defectdojo sync", flag.ContinueOnError)
	flags.SetOutput(stderr)
	product := flags.Int("product", 0, "DefectDojo product ID")
	repo := flags.String("repository", "", "owner/name the findings belong to in Concord")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *product <= 0 || !repository.MatchString(*repo) {
		fmt.Fprintln(stderr, defectdojoUsage)
		return 2
	}
	client := defectdojo.Client{URL: os.Getenv("DEFECTDOJO_URL"), Token: os.Getenv("DEFECTDOJO_API_KEY")}
	if client.URL == "" || client.Token == "" {
		fmt.Fprintln(stderr, "Set DEFECTDOJO_URL and DEFECTDOJO_API_KEY")
		return 2
	}
	config, err := triageFromEnv()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	pool, err := openStore(ctx, os.Getenv("CONCORD_DATABASE_URL"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer pool.Close()
	report, err := defectdojo.Sync(ctx, client, pool, *product, *repo, config)
	fmt.Fprintf(stdout, "DefectDojo product %d: %d active, %d already decided, %d triaged, %d written back\n",
		*product, report.Read, report.Skipped, report.Triaged, report.WrittenBack)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
