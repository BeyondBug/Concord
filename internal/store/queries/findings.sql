-- name: CreateFinding :one
INSERT INTO concord.findings (id, severity, artifact, repo, source, path, agent, result)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: GetFinding :one
SELECT * FROM concord.findings WHERE id = $1;

-- name: ListFindings :many
SELECT * FROM concord.findings
WHERE (sqlc.narg(severity)::text IS NULL OR severity = sqlc.narg(severity))
  AND (sqlc.narg(path)::text IS NULL OR path = sqlc.narg(path))
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(row_limit);
