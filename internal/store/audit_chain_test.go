package store_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/store"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestAuditChain(t *testing.T) {
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to test the audit chain")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool := testDatabase(t, ctx, dsn)
	migrations := stdlib.OpenDBFromPool(pool)
	defer migrations.Close()
	migrator, err := store.NewMigrator(migrations)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := migrator.UpTo(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO concord.audit (finding_id, path, reason, correlation_id)
		VALUES ('F-1', 'ai_path', 'legacy first', 'req-1'), ('F-2', 'fast_path', 'legacy second', 'req-2')`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrator.Up(ctx); err != nil {
		t.Fatal(err)
	}
	q := db.New(pool)
	checkVerification(t, ctx, q, 2, -1)

	const writers = 8
	errs := make(chan error, writers)
	for index := range writers {
		go func() {
			_, err := q.AppendAudit(ctx, db.AppendAuditParams{
				FindingID: "F-3", Path: "ai_path", Reason: fmt.Sprintf("decision %d", index), CorrelationID: "req-3",
				Actor: []byte(`{"subject":"operator","kind":"api_key","role":"triager"}`),
			})
			errs <- err
		}()
	}
	for range writers {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	checkVerification(t, ctx, q, 2+writers, -1)
	entries, err := q.ListAudit(ctx, db.ListAuditParams{RowLimit: 2 + writers})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2+writers {
		t.Fatalf("expected %d entries, got %d", 2+writers, len(entries))
	}
	for index, entry := range entries {
		if entry.ChainPosition != int64(len(entries)-index) || len(entry.Hash) != 64 {
			t.Fatalf("unexpected chain position or hash for %#v", entry)
		}
		if index+1 < len(entries) && entry.PrevHash != entries[index+1].Hash {
			t.Fatalf("broken link at entry %d", entry.ChainPosition)
		}
	}
	if first := entries[len(entries)-1]; first.Reason != "legacy first" || first.PrevHash != "" || first.Actor != nil {
		t.Fatalf("unexpected genesis entry: %#v", first)
	}

	for _, tc := range []struct {
		name     string
		query    string
		checked  int64
		firstBad int64
	}{
		{"id", "UPDATE concord.audit SET id = DEFAULT WHERE chain_position = 2", 10, 1},
		{"finding", "UPDATE concord.audit SET finding_id = 'F-other' WHERE chain_position = 2", 10, 1},
		{"path", "UPDATE concord.audit SET path = 'ai_path' WHERE chain_position = 2", 10, 1},
		{"reason", "UPDATE concord.audit SET reason = 'changed' WHERE chain_position = 2", 10, 1},
		{"agent", "UPDATE concord.audit SET agent = 'infra' WHERE chain_position = 2", 10, 1},
		{"correlation", "UPDATE concord.audit SET correlation_id = 'other' WHERE chain_position = 2", 10, 1},
		{"timestamp", "UPDATE concord.audit SET created_at = created_at + interval '1 microsecond' WHERE chain_position = 2", 10, 1},
		{"actor", "UPDATE concord.audit SET actor = '{}' WHERE chain_position = 2", 10, 1},
		{"position", "UPDATE concord.audit SET chain_position = 0 WHERE chain_position = 1", 10, 0},
		{"previous hash", "UPDATE concord.audit SET prev_hash = '' WHERE chain_position = 2", 10, 1},
		{"hash", "UPDATE concord.audit SET hash = '' WHERE chain_position = 2", 10, 1},
		{"middle deletion", "DELETE FROM concord.audit WHERE chain_position = 2", 9, 1},
		{"tail deletion", "DELETE FROM concord.audit WHERE chain_position = 10", 9, 9},
		{"all rows deleted", "DELETE FROM concord.audit", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, tc.query); err != nil {
				t.Fatal(err)
			}
			checkVerification(t, ctx, q.WithTx(tx), tc.checked, tc.firstBad)
		})
	}
	checkVerification(t, ctx, q, 2+writers, -1)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := q.WithTx(tx).AppendAudit(ctx, db.AppendAuditParams{Reason: "rolled back"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	checkVerification(t, ctx, q, 2+writers, -1)
}

func checkVerification(t *testing.T, ctx context.Context, q *db.Queries, checked, firstBad int64) {
	t.Helper()
	row, err := q.VerifyAudit(ctx)
	if err != nil || row.EntryCount != checked || row.FirstBadEntry != firstBad {
		t.Fatalf("verification = %+v, want checked=%d, first_bad=%d, error=%v", row, checked, firstBad, err)
	}
}
