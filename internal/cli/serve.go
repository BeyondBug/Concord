package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/httpapi"
	"github.com/BeyondBug/Concord/internal/queue"
	"github.com/BeyondBug/Concord/internal/store"
	"github.com/BeyondBug/Concord/internal/store/db"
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
	if err := runServer(ctx, *listen, os.Getenv("CONCORD_DATABASE_URL"), authentication, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runServer(ctx context.Context, address, dsn string, authentication *auth.Authenticator, stdout io.Writer) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()

	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	pool, err := store.Open(startup, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	migrationDB := stdlib.OpenDBFromPool(pool)
	defer migrationDB.Close()
	migrator, err := store.NewMigrator(migrationDB)
	if err != nil {
		return fmt.Errorf("configure migrations: %w", err)
	}
	if _, err := migrator.Up(startup); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	if err := queue.Migrate(startup, pool); err != nil {
		return err
	}
	cancel()

	provider := os.Getenv("LLM_PROVIDER")
	if provider == "" {
		provider = "ollama"
	}
	server := &http.Server{
		Handler:           httpapi.NewHandler(db.New(pool), authentication, provider),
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
