package store_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/store"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func TestOpenRejectsInvalidConfiguration(t *testing.T) {
	for _, dsn := range []string{" ", "invalid-connection-option"} {
		pool, err := store.Open(t.Context(), dsn)
		if pool != nil || err == nil {
			t.Fatal("expected a configuration error and no pool")
		}
	}
}

func TestOpenHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	pool, err := store.Open(ctx, "host=127.0.0.1 port=1")
	if pool != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected a canceled connection and no pool, got %v", err)
	}
}

func TestPostgresMigrateAndQuery(t *testing.T) {
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to run PostgreSQL integration tests")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool := testDatabase(t, ctx, dsn)

	// Represent a Python store colocated in the same database.
	if _, err := pool.Exec(ctx, "CREATE TABLE public.findings (id text PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO public.findings VALUES ('legacy')"); err != nil {
		t.Fatal(err)
	}
	migrationDB := stdlib.OpenDBFromPool(pool)
	defer migrationDB.Close()
	migrator, err := store.NewMigrator(migrationDB)
	if err != nil {
		t.Fatal(err)
	}
	otherMigrator, err := store.NewMigrator(migrationDB)
	if err != nil {
		t.Fatal(err)
	}
	applyTogether(t, ctx, migrator, otherMigrator)
	if applied, err := migrator.Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("repeat migrations: %v (%v)", err, applied)
	}

	queries := db.New(pool)
	t.Run("findings", func(t *testing.T) { checkFindings(t, ctx, queries) })
	t.Run("audit", func(t *testing.T) { checkAudit(t, ctx, queries) })
	t.Run("users", func(t *testing.T) { checkUsers(t, ctx, queries) })
	t.Run("jobs", func(t *testing.T) { checkJobs(t, ctx, queries) })

	if _, err := migrator.DownTo(ctx, 0); err != nil {
		t.Fatalf("roll back migrations: %v", err)
	}
	var schemaRemoved bool
	if err := pool.QueryRow(ctx, "SELECT to_regnamespace('concord') IS NULL").Scan(&schemaRemoved); err != nil || !schemaRemoved {
		t.Fatalf("schema removed = %t, error = %v", schemaRemoved, err)
	}
	var legacyID string
	if err := pool.QueryRow(ctx, "SELECT id FROM public.findings").Scan(&legacyID); err != nil || legacyID != "legacy" {
		t.Fatalf("legacy row = %q, error = %v", legacyID, err)
	}
	if applied, err := migrator.Up(ctx); err != nil || len(applied) == 0 {
		t.Fatalf("reapply migrations: %v (%v)", err, applied)
	}
}

func applyTogether(t *testing.T, ctx context.Context, first, second *goose.Provider) {
	t.Helper()
	type result struct {
		applied int
		err     error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for _, migrator := range []*goose.Provider{first, second} {
		go func() {
			<-start
			applied, err := migrator.Up(ctx)
			results <- result{len(applied), err}
		}()
	}
	close(start)
	left, right := <-results, <-results
	if left.err != nil || right.err != nil || (left.applied > 0) == (right.applied > 0) {
		t.Fatalf("expected one provider to apply the migrations, got %+v and %+v", left, right)
	}
}

func testDatabase(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	admin, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := "concord_test_" + rand.Text()
	identifier := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+identifier); err != nil {
		t.Fatalf("create integration database: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+identifier); err != nil {
			t.Errorf("drop integration database: %v", err)
		}
	})
	config := admin.Config()
	config.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func checkFindings(t *testing.T, ctx context.Context, queries *db.Queries) {
	row := db.CreateFindingParams{
		ID: "F-1", Severity: "HIGH", Artifact: "infra/main.tf", Repo: "example/project",
		Source: "scanner", Path: "fast_path", Result: []byte(`{"path":"fast_path"}`),
	}
	if _, err := queries.CreateFinding(ctx, row); err != nil {
		t.Fatal(err)
	}
	finding, err := queries.GetFinding(ctx, row.ID)
	if err != nil || finding.Repo != row.Repo || finding.Agent.Valid || !finding.CreatedAt.Valid || !json.Valid(finding.Result) {
		t.Fatalf("finding = %+v, error = %v", finding, err)
	}
	row.ID, row.Severity = "F-2", "LOW"
	if _, err := queries.CreateFinding(ctx, row); err != nil {
		t.Fatal(err)
	}
	findings, err := queries.ListFindings(ctx, db.ListFindingsParams{
		Severity: pgtype.Text{String: "HIGH", Valid: true}, RowLimit: 10,
	})
	if err != nil || len(findings) != 1 || findings[0].ID != "F-1" {
		t.Fatalf("filtered findings = %+v, error = %v", findings, err)
	}
	if _, err := queries.GetFinding(ctx, "missing"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing finding error = %v, want pgx.ErrNoRows", err)
	}
}

func checkAudit(t *testing.T, ctx context.Context, queries *db.Queries) {
	for _, id := range []string{"F-1", "F-2", "F-1"} {
		if _, err := queries.AppendAudit(ctx, db.AppendAuditParams{
			FindingID: id, Path: "fast_path", Reason: "RULE", CorrelationID: "request-1",
		}); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := queries.ListAudit(ctx, db.ListAuditParams{
		FindingID: pgtype.Text{String: "F-1", Valid: true}, RowLimit: 10,
	})
	if err != nil || len(entries) != 2 || entries[0].FindingID != "F-1" || entries[1].FindingID != "F-1" || entries[0].ID <= entries[1].ID {
		t.Fatalf("filtered audit trail = %+v, error = %v", entries, err)
	}
}

func checkUsers(t *testing.T, ctx context.Context, queries *db.Queries) {
	for _, issuer := range []string{"https://one.example", "https://two.example"} {
		if _, err := queries.CreateUser(ctx, db.CreateUserParams{
			Issuer: issuer, Subject: "reader", Role: "viewer",
		}); err != nil {
			t.Fatal(err)
		}
	}
	user, err := queries.GetUser(ctx, db.GetUserParams{Issuer: "https://one.example", Subject: "reader"})
	if err != nil || user.Issuer != "https://one.example" || user.Role != "viewer" {
		t.Fatalf("user = %+v, error = %v", user, err)
	}
}

func checkJobs(t *testing.T, ctx context.Context, queries *db.Queries) {
	created, err := queries.CreateJob(ctx, db.CreateJobParams{
		Kind: "scan", Repository: pgtype.Text{String: "example/project", Valid: true},
	})
	if err != nil || !created.ID.Valid {
		t.Fatalf("create job = %+v, error = %v", created, err)
	}
	job, err := queries.GetJob(ctx, created.ID)
	if err != nil || job.State != "queued" || job.Attempts != 0 || job.FinishedAt.Valid || len(job.FindingIds) != 0 {
		t.Fatalf("job = %+v, error = %v", job, err)
	}
}
