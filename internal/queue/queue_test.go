package queue_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/queue"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/testdb"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

type retryNow struct{}

func (retryNow) NextRetry(*rivertype.JobRow) time.Time { return time.Now() }

func TestFailingScanRetriesThenDeadLetters(t *testing.T) {
	pool := testdb.Pool(t)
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
	pool := testdb.Pool(t)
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
