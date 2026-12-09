-- name: CreateUser :one
INSERT INTO concord.users (issuer, subject, display_name, role)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: GetUser :one
SELECT * FROM concord.users WHERE issuer = $1 AND subject = $2;
