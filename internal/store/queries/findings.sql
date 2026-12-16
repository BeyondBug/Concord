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

-- name: FindingCounts :many
SELECT severity, count(*) AS total,
    count(*) FILTER (WHERE path = 'fast_path') AS fast,
    count(*) FILTER (WHERE path = 'ai_path'
        AND result->'auto_resolved' = 'false'::jsonb
        AND coalesce(result->>'approved_by', '') = ''
        AND result->'rejected' IS DISTINCT FROM 'true'::jsonb
        AND result->'expired' IS DISTINCT FROM 'true'::jsonb) AS tiebreaks
FROM concord.findings
GROUP BY severity;

-- name: ListIncidents :many
SELECT artifact, count(*) AS finding_count, max(created_at)::timestamptz AS last_seen,
    (array_agg(severity ORDER BY array_position(
        ARRAY['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'], severity)))[1]::text AS max_severity,
    count(*) FILTER (WHERE path = 'ai_path'
        AND result->'auto_resolved' = 'false'::jsonb
        AND coalesce(result->>'approved_by', '') = ''
        AND result->'rejected' IS DISTINCT FROM 'true'::jsonb
        AND result->'expired' IS DISTINCT FROM 'true'::jsonb) AS unresolved
FROM concord.findings
GROUP BY artifact
ORDER BY min(array_position(ARRAY['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'], severity)),
    finding_count DESC, last_seen DESC, artifact
LIMIT sqlc.arg(row_limit);
