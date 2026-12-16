-- name: AppendAudit :one
INSERT INTO concord.audit (finding_id, path, reason, agent, correlation_id)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: ListAudit :many
SELECT * FROM concord.audit
WHERE (sqlc.narg(finding_id)::text IS NULL OR finding_id = sqlc.narg(finding_id))
ORDER BY id DESC
LIMIT sqlc.arg(row_limit);

-- name: FindingTimeline :many
SELECT * FROM concord.audit WHERE finding_id = $1 ORDER BY id;
