-- name: AppendAudit :one
INSERT INTO concord.audit (finding_id, path, reason, agent, correlation_id, actor)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: ListAudit :many
SELECT * FROM concord.audit
WHERE (sqlc.narg(finding_id)::text IS NULL OR finding_id = sqlc.narg(finding_id))
ORDER BY chain_position DESC
LIMIT sqlc.arg(row_limit);

-- name: FindingTimeline :many
SELECT * FROM concord.audit WHERE finding_id = $1 ORDER BY chain_position;

-- name: VerifyAudit :one
WITH ordered AS (
    SELECT a.chain_position, a.prev_hash, a.hash, concord.audit_digest(a) AS expected_hash,
        row_number() OVER chain AS row_index,
        lag(a.hash, 1, '') OVER chain AS expected_prev_hash
    FROM concord.audit a
    WINDOW chain AS (ORDER BY a.chain_position)
), checked AS (
    SELECT count(*) AS entry_count,
        min(row_index - 1) FILTER (
            WHERE chain_position IS DISTINCT FROM row_index
                OR prev_hash IS DISTINCT FROM expected_prev_hash
                OR hash IS DISTINCT FROM expected_hash
        ) AS first_invalid
    FROM ordered
)
SELECT entry_count::bigint,
    coalesce(first_invalid, CASE
        WHEN head.last_position IS DISTINCT FROM entry_count
            OR head.last_hash IS DISTINCT FROM coalesce(
                (SELECT hash FROM concord.audit ORDER BY chain_position DESC LIMIT 1), ''
            )
        THEN entry_count
        ELSE -1
    END)::bigint AS first_bad_entry
FROM checked
LEFT JOIN concord.audit_head head ON head.singleton;
