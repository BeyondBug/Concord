package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/holmes"
	"github.com/BeyondBug/Concord/internal/httpapi"
	"github.com/BeyondBug/Concord/internal/llm"
	"github.com/BeyondBug/Concord/internal/queue"
	"github.com/BeyondBug/Concord/internal/report"
	"github.com/BeyondBug/Concord/internal/scan"
	"github.com/BeyondBug/Concord/internal/scanners"
	"github.com/BeyondBug/Concord/internal/store"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/triage"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

func serve(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("concord serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	listen := flags.String("listen", "127.0.0.1:8080", "HTTP listen address")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "serve accepts flags only")
		return 2
	}
	_, _, err := net.SplitHostPort(*listen)
	if err != nil {
		fmt.Fprintln(stderr, "listen address must include a host and port")
		return 2
	}
	authentication, err := auth.New(ctx, auth.Config{
		LegacyKey: os.Getenv("CONCORD_API_KEY"),
		KeysJSON:  os.Getenv("CONCORD_API_KEYS"),
		Issuer:    os.Getenv("CONCORD_OIDC_ISSUER"),
		Audience:  os.Getenv("CONCORD_OIDC_AUDIENCE"),
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	secret := strings.TrimSpace(os.Getenv("WEBHOOK_SECRET"))
	if secret == "" || secret == "changeme" {
		fmt.Fprintln(stderr, "WEBHOOK_SECRET is not set (or is a placeholder). Generate one with: openssl rand -hex 32")
		return 1
	}
	triageConfig, err := triageFromEnv()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	triageConfig.Witness = nil // SARIF ingest triages inside the request; only the worker waits for HolmesGPT
	if err := runServer(ctx, *listen, os.Getenv("CONCORD_DATABASE_URL"), authentication, []byte(secret), triageConfig, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// openStore connects and applies the Concord and queue migrations.
func openStore(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	pool, err := store.Open(startup, dsn)
	if err != nil {
		return nil, err
	}
	migrationDB := stdlib.OpenDBFromPool(pool)
	defer migrationDB.Close()
	migrator, err := store.NewMigrator(migrationDB)
	if err == nil {
		_, err = migrator.Up(startup)
	}
	if err == nil {
		err = queue.Migrate(startup, pool)
	}
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("apply migrations: %w", err)
	}
	return pool, nil
}

// gitHosts reads CONCORD_GIT_HOSTS, a comma-separated list; github.com by default.
func gitHosts() []string {
	var hosts []string
	for _, host := range strings.Split(os.Getenv("CONCORD_GIT_HOSTS"), ",") {
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return []string{"github.com"}
	}
	return hosts
}

func runServer(ctx context.Context, address, dsn string, authentication *auth.Authenticator, secret []byte, triageConfig findings.TriageConfig, stdout io.Writer) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()

	pool, err := openStore(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	inserter, err := queue.NewClient(pool, nil, queue.Options{})
	if err != nil {
		return err
	}

	provider := os.Getenv("LLM_PROVIDER")
	if provider == "" {
		provider = "ollama"
	}
	server := &http.Server{
		Handler: httpapi.NewHandler(httpapi.Config{
			Pool: pool, Queries: db.New(pool), Auth: authentication, Provider: provider,
			WebhookSecret: secret, GitHosts: gitHosts(), Triage: triageConfig,
			GitHub: httpapi.GitHub{Token: os.Getenv("GITHUB_TOKEN"), API: os.Getenv("CONCORD_GITHUB_API_URL")},
			Enqueue: func(ctx context.Context, repository, cloneURL, sha string) (db.ConcordJob, error) {
				return queue.Enqueue(ctx, pool, inserter, repository, cloneURL, sha)
			},
		}),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	fmt.Fprintf(stdout, "Concord listening on %s\n", listener.Addr())

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	}
}

func worker(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "Usage: concord worker")
		return 2
	}
	pool, err := openStore(ctx, os.Getenv("CONCORD_DATABASE_URL"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer pool.Close()
	triageConfig, err := triageFromEnv()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	rules, err := scanners.PrepareRules(ctx, os.Getenv("CONCORD_SEMGREP_RULES"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer os.RemoveAll(rules)
	model, err := llm.FromEnv()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	github := report.GitHub{Token: os.Getenv("GITHUB_TOKEN"), API: os.Getenv("CONCORD_GITHUB_API_URL")}
	analyze := func(ctx context.Context, dir string, args queue.ScanArgs) error {
		results, scanErr := scanners.RunAll(ctx, scanners.Default, dir, rules)
		ids, err := findings.Record(ctx, pool, args.JobID, args.Repository, args.CommitSHA, dir, results)
		if err == nil {
			err = findings.Triage(ctx, pool, ids, args.JobID.String(), triageConfig, scannerNames()...)
		}
		log.Printf("scanned %s at %s: %d results, %d findings", args.Repository, args.CommitSHA, len(results), len(ids))
		if scanErr == nil && err == nil {
			// A failed attempt is retried, so only a complete run is reported.
			report.Run(ctx, pool, github, model, args.Repository, args.CommitSHA, ids)
		}
		return errors.Join(scanErr, err)
	}
	client, err := queue.NewClient(pool, scan.Scanner(analyze), queue.Options{Workers: 2})
	if err == nil {
		err = client.Start(ctx)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "Concord worker started")
	<-ctx.Done()
	stop, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := client.Stop(stop); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// triageFromEnv reads θ from CONCORD_TRIAGE_THETA (default HIGH) and the
// optional HolmesGPT witness from HOLMESGPT_URL (and HOLMESGPT_MODEL).
func triageFromEnv() (findings.TriageConfig, error) {
	config := findings.DefaultTriage
	if url := os.Getenv("HOLMESGPT_URL"); url != "" {
		config.Witness = holmes.Client{URL: url, Model: os.Getenv("HOLMESGPT_MODEL"),
			AllowHTTP: os.Getenv("CONCORD_ALLOW_INSECURE_TRANSPORT") == "1"}
	}
	if theta := strings.ToUpper(strings.TrimSpace(os.Getenv("CONCORD_TRIAGE_THETA"))); theta != "" {
		if !triage.ValidSeverity(theta) {
			return config, fmt.Errorf("CONCORD_TRIAGE_THETA must be a severity, got %q", theta)
		}
		config.Theta = theta
	}
	return config, nil
}

func scannerNames() []string {
	names := make([]string, len(scanners.Default))
	for i, s := range scanners.Default {
		names[i] = s.Name
	}
	return names
}
