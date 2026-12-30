package findings_test

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/sarif"
	"github.com/BeyondBug/Concord/internal/store"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

func checkout(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

const bucket = "resource \"aws_s3_bucket\" \"data\" {\n  acl = \"public-read\"\n}\n"

func TestFingerprintSurvivesLineShifts(t *testing.T) {
	before := []sarif.Result{{Tool: "checkov", RuleID: "CKV_AWS_20", File: "main.tf", StartLine: 2}}
	after := []sarif.Result{{Tool: "checkov", RuleID: "CKV_AWS_20", File: "main.tf", StartLine: 5}}
	a := findings.Fingerprints("o/r", checkout(t, bucket), before)
	b := findings.Fingerprints("o/r", checkout(t, "# a\n# b\n# c\n"+bucket), after)
	if a[0] != b[0] {
		t.Fatal("moving the violation down three lines changed its fingerprint")
	}
	other := findings.Fingerprints("o/other", checkout(t, bucket), before)
	if other[0] == a[0] {
		t.Fatal("another repository shares the fingerprint")
	}
}

func TestIdenticalLinesGetDistinctFingerprints(t *testing.T) {
	dir := checkout(t, "acl = \"public-read\"\nacl = \"public-read\"\n")
	results := []sarif.Result{
		{Tool: "checkov", RuleID: "R", File: "main.tf", StartLine: 1},
		{Tool: "checkov", RuleID: "R", File: "main.tf", StartLine: 2},
	}
	got := findings.Fingerprints("o/r", dir, results)
	if got[0] == got[1] {
		t.Fatal("two violations on identical lines merged")
	}
}

func TestRecordKeepsOneFindingAcrossScans(t *testing.T) {
	pool := testDatabase(t)
	ctx := t.Context()
	q := db.New(pool)
	first := []sarif.Result{{Tool: "checkov", RuleID: "CKV_AWS_20", Level: "error", File: "main.tf", StartLine: 2, EndLine: 2}}
	ids, err := findings.Record(ctx, pool, pgtype.UUID{}, "o/r", strings.Repeat("a", 40), checkout(t, bucket), first)
	if err != nil || len(ids) != 1 {
		t.Fatalf("ids = %v, err = %v", ids, err)
	}
	second := []sarif.Result{{Tool: "checkov", RuleID: "CKV_AWS_20", Level: "error", File: "main.tf", StartLine: 4, EndLine: 4}}
	again, err := findings.Record(ctx, pool, pgtype.UUID{}, "o/r", strings.Repeat("b", 40), checkout(t, "\n\n"+bucket), second)
	if err != nil || len(again) != 1 || again[0] != ids[0] {
		t.Fatalf("second scan ids = %v (first %v), err = %v", again, ids, err)
	}
	row, err := q.GetFinding(ctx, ids[0])
	if err != nil || row.StartLine.Int32 != 4 || row.CommitSha.String != strings.Repeat("b", 40) ||
		row.State != "open" || row.Severity != "HIGH" || row.Path != "pending" {
		t.Fatalf("row = %+v, err = %v", row, err)
	}
	audit, err := q.FindingTimeline(ctx, ids[0])
	if err != nil || len(audit) != 1 || !strings.HasPrefix(audit[0].Reason, "DETECTED") {
		t.Fatalf("audit = %+v, err = %v", audit, err)
	}
}

func testDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to run finding storage tests")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := "concord_test_" + strings.ToLower(rand.Text())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
	})
	config := admin.Config()
	config.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	migrationDB := stdlib.OpenDBFromPool(pool)
	defer migrationDB.Close()
	migrator, err := store.NewMigrator(migrationDB)
	if err == nil {
		_, err = migrator.Up(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	return pool
}
