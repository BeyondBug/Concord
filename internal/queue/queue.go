// Package queue runs Concord scan jobs on River, backed by PostgreSQL.
//
// A job that keeps failing is retried up to MaxAttempts times. River then
// discards it, and Concord records the job as dead: that is the dead-letter
// queue, listed by state in concord.jobs.
package queue

import (
	"context"
	"fmt"
	"time"

	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
)

// Schema holds River's own tables, apart from the Goose-managed concord schema.
const Schema = "river"

// MaxAttempts is how many times a scan runs before it is dead-lettered.
const MaxAttempts = 5

// ScanArgs is the payload of a scan job.
type ScanArgs struct {
	JobID      pgtype.UUID `json:"job_id"`
	Repository string      `json:"repository"`
	CloneURL   string      `json:"clone_url"`
	CommitSHA  string      `json:"commit_sha"`
}

// Kind names the job type in River.
func (ScanArgs) Kind() string { return "scan" }

// Scanner performs one scan attempt.
type Scanner func(ctx context.Context, args ScanArgs) error

// Migrate creates or upgrades River's tables.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	if _, err := pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+Schema); err != nil {
		return fmt.Errorf("create queue schema: %w", err)
	}
	migrator, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{Schema: Schema})
	if err != nil {
		return err
	}
	if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return fmt.Errorf("migrate queue: %w", err)
	}
	return nil
}

// Options tunes a client. Zero values use River's defaults.
type Options struct {
	Workers     int
	RetryPolicy river.ClientRetryPolicy
}

// NewClient returns a River client. With a nil scanner it can only insert jobs,
// which is what the API server needs; the worker passes a scanner.
func NewClient(pool *pgxpool.Pool, scan Scanner, options Options) (*river.Client[pgx.Tx], error) {
	config := &river.Config{Schema: Schema, MaxAttempts: MaxAttempts, RetryPolicy: options.RetryPolicy}
	if scan != nil {
		workers := river.NewWorkers()
		if err := river.AddWorkerSafely(workers, &scanWorker{queries: db.New(pool), scan: scan}); err != nil {
			return nil, err
		}
		config.Workers = workers
		config.Queues = map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: max(options.Workers, 1)}}
	}
	return river.NewClient(riverpgxv5.New(pool), config)
}

// Enqueue records a scan job and queues it in one transaction, so a job row
// never exists without its River job or the other way round.
func Enqueue(ctx context.Context, pool *pgxpool.Pool, client *river.Client[pgx.Tx], repository, cloneURL, commitSHA string) (db.ConcordJob, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return db.ConcordJob{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // a no-op after Commit
	job, err := db.New(tx).CreateJob(ctx, db.CreateJobParams{
		Kind:       "scan",
		Repository: pgtype.Text{String: repository, Valid: true},
		CommitSha:  pgtype.Text{String: commitSHA, Valid: true},
	})
	if err != nil {
		return db.ConcordJob{}, err
	}
	args := ScanArgs{JobID: job.ID, Repository: repository, CloneURL: cloneURL, CommitSHA: commitSHA}
	if _, err := client.InsertTx(ctx, tx, args, nil); err != nil {
		return db.ConcordJob{}, fmt.Errorf("queue scan job: %w", err)
	}
	return job, tx.Commit(ctx)
}

type scanWorker struct {
	river.WorkerDefaults[ScanArgs]
	queries *db.Queries
	scan    Scanner
}

func (w *scanWorker) Timeout(*river.Job[ScanArgs]) time.Duration { return 15 * time.Minute }

func (w *scanWorker) Work(ctx context.Context, job *river.Job[ScanArgs]) error {
	id := job.Args.JobID
	if err := w.queries.StartJobAttempt(ctx, db.StartJobAttemptParams{ID: id, Attempts: int32(job.Attempt)}); err != nil {
		return err
	}
	scanErr := w.scan(ctx, job.Args)
	finish := db.FinishJobAttemptParams{ID: id, State: "done"}
	if scanErr != nil {
		finish.State = "failed"
		if job.Attempt >= job.MaxAttempts {
			finish.State = "dead"
		}
		finish.Error = pgtype.Text{String: scanErr.Error(), Valid: true}
	}
	// A fresh context so the outcome is recorded even when the attempt timed out.
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := w.queries.FinishJobAttempt(recordCtx, finish); err != nil {
		return fmt.Errorf("record job outcome: %w", err)
	}
	return scanErr
}
