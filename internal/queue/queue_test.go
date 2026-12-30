package queue_test

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/queue"
	"github.com/BeyondBug/Concord/internal/store"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

type retryNow struct{}

func (retryNow) NextRetry(*rivertype.JobRow) time.Time { return time.Now() }

func TestFailingScanRetriesThenDeadLetters(t *testing.T) {
	pool := testDatabase(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	var attempts atomic.Int32
	failing := func(context.Context, queue.ScanArgs) error {
		attempts.Add(1)
		return errors.New("scanner crashed")
	}
	client, err := queue.NewClient(pool, failing, queue.Options{RetryPolicy: retryNow{}})
	if err != nil {
		t.Fatal(err)
	}
	discarded, stop := client.Subscribe(river.EventKindJobFailed)
	defer stop()
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Stop(context.Background()) //nolint:errcheck

	job, err := queue.Enqueue(ctx, pool, client, "example/project", "https://github.com/example/project.git", "0123456789abcdef0123456789abcdef01234567")
	if err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case event := <-discarded:
			if event.Job.State != rivertype.JobStateDiscarded {
				continue
			}
		case <-ctx.Done():
			t.Fatalf("job was not dead-lettered; %d attempts ran", attempts.Load())
		}
		break
	}

	got, err := db.New(pool).GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "dead" || got.Attempts != queue.MaxAttempts || got.Error.String != "scanner crashed" || !got.FinishedAt.Valid {
		t.Fatalf("job = %+v", got)
	}
	if attempts.Load() != queue.MaxAttempts {
		t.Fatalf("scanner ran %d times, want %d", attempts.Load(), queue.MaxAttempts)
	}
}

func TestSucceedingScanIsDone(t *testing.T) {
	pool := testDatabase(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client, err := queue.NewClient(pool, func(context.Context, queue.ScanArgs) error { return nil }, queue.Options{})
	if err != nil {
		t.Fatal(err)
	}
	completed, stop := client.Subscribe(river.EventKindJobCompleted)
	defer stop()
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Stop(context.Background()) //nolint:errcheck
	job, err := queue.Enqueue(ctx, pool, client, "example/project", "https://github.com/example/project.git", "0123456789abcdef0123456789abcdef01234567")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-completed:
	case <-ctx.Done():
		t.Fatal("job did not complete")
	}
	got, err := db.New(pool).GetJob(ctx, job.ID)
	if err != nil || got.State != "done" || got.Attempts != 1 || got.Error.Valid {
		t.Fatalf("job = %+v, error = %v", got, err)
	}
}

// testDatabase returns a migrated pool on a fresh database that is dropped afterwards.
func testDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to run queue tests")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	identifier := pgx.Identifier{"concord_test_" + rand.Text()}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+identifier); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+identifier+" WITH (FORCE)"); err != nil {
			t.Errorf("drop test database: %v", err)
		}
	})
	config := admin.Config()
	config.ConnConfig.Database = identifier[1 : len(identifier)-1]
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	migrationDB := stdlib.OpenDBFromPool(pool)
	defer migrationDB.Close()
	migrator, err := store.NewMigrator(migrationDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := migrator.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := queue.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}
