-- name: CreateJob :one
INSERT INTO concord.jobs (kind, repository, commit_sha)
VALUES ($1, $2, $3)
RETURNING *;

-- name: GetJob :one
SELECT * FROM concord.jobs WHERE id = $1;

-- name: StartJobAttempt :exec
UPDATE concord.jobs SET state = 'running', attempts = sqlc.arg(attempts), error = NULL
WHERE id = sqlc.arg(id);

-- name: FinishJobAttempt :exec
UPDATE concord.jobs
SET state = sqlc.arg(state), error = sqlc.narg(error),
    finished_at = CASE WHEN sqlc.arg(state) IN ('done', 'dead') THEN now() END
WHERE id = sqlc.arg(id);

-- name: SetJobFindings :exec
UPDATE concord.jobs SET finding_ids = sqlc.arg(finding_ids) WHERE id = sqlc.arg(id);
