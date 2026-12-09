-- name: CreateJob :one
INSERT INTO concord.jobs (kind, repository, commit_sha)
VALUES ($1, $2, $3)
RETURNING *;

-- name: GetJob :one
SELECT * FROM concord.jobs WHERE id = $1;
