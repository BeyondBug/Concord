# Go PostgreSQL store

Go data lives in the `concord` schema. Goose records migration versions in
`public.concord_goose_db_version`. The migration role needs permission to
create schemas and tables. Migrations use a PostgreSQL advisory lock to
serialize concurrent runs. A rollback removes the Go schema and its rows.

`store.Open` opens and checks a pgx pool. Pass `stdlib.OpenDBFromPool(pool)` to
`store.NewMigrator` to apply the embedded migrations with Goose. Use
`db.New(pool)` for sqlc queries. The caller owns both connection handles and
closes the migration handle before closing the pool.

After adjusting a migration or query, run `sqlc generate` with sqlc 1.31.1
from the repository root and commit the diff in `internal/store/db`.

Set `CONCORD_TEST_POSTGRES_DSN` to a Postgres connection string before running
`go test -count=1 ./...`. The test role needs `CREATEDB`. The integration test
creates its own temporary database to exercise queries, migration rollback,
and reapplication.
