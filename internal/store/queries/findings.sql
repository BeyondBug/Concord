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
  AND (sqlc.narg(state)::text IS NULL OR state = sqlc.narg(state))
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(row_limit);

-- name: FindingCounts :many
SELECT severity, count(*) AS total,
    count(*) FILTER (WHERE path = 'fast_path') AS fast,
    count(*) FILTER (WHERE path = 'ai_path') AS ai,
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

-- name: UpsertScanFinding :one
-- A violation seen again keeps its row, ID and triage state; only where and
-- when it was last seen change.
INSERT INTO concord.findings (id, severity, artifact, repo, source, path, result,
    fingerprint, rule_id, start_line, end_line, commit_sha)
VALUES (sqlc.arg(id), sqlc.arg(severity), sqlc.arg(artifact), sqlc.arg(repo), sqlc.arg(source), 'pending',
    sqlc.arg(result), sqlc.arg(fingerprint), sqlc.arg(rule_id), sqlc.arg(start_line), sqlc.arg(end_line),
    sqlc.arg(commit_sha))
ON CONFLICT (fingerprint) DO UPDATE SET
    start_line = EXCLUDED.start_line, end_line = EXCLUDED.end_line,
    commit_sha = EXCLUDED.commit_sha, last_seen_at = now(),
    result = CASE WHEN concord.findings.path = 'pending' THEN EXCLUDED.result ELSE concord.findings.result END
RETURNING id, (xmax = 0)::boolean AS inserted;

-- name: LockFinding :one
SELECT * FROM concord.findings WHERE id = $1 FOR UPDATE;

-- name: UpdateFindingTriage :one
UPDATE concord.findings SET state = sqlc.arg(state), assignee = sqlc.narg(assignee)
WHERE id = sqlc.arg(id)
RETURNING *;

-- name: PendingFindings :many
SELECT * FROM concord.findings
WHERE id = ANY(sqlc.arg(ids)::text[]) AND path = 'pending'
ORDER BY id
FOR UPDATE;

-- name: TriagedAtLocation :many
-- Earlier triaged findings at the same place, for the gate's duplicate check.
SELECT source, rule_id FROM concord.findings
WHERE repo = sqlc.arg(repo) AND artifact = sqlc.arg(artifact)
  AND start_line IS NOT DISTINCT FROM sqlc.narg(start_line)
  AND path <> 'pending' AND id <> sqlc.arg(id);

-- name: SetFindingDecision :exec
UPDATE concord.findings SET path = sqlc.arg(path), agent = sqlc.narg(agent), result = sqlc.arg(result)
WHERE id = sqlc.arg(id);

-- name: PendingApprovals :many
SELECT * FROM concord.findings
WHERE path = 'ai_path' AND result->'needs_approval' = 'true'::jsonb
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(row_limit);

-- name: FinalizeFinding :one
-- The one conditional write behind approve, reject and expire: it succeeds
-- only while the finding still waits for a human, so exactly one request wins.
UPDATE concord.findings
SET result = result || sqlc.arg(patch)::jsonb || '{"needs_approval": false}'::jsonb,
    agent = coalesce(sqlc.narg(agent), agent)
WHERE id = sqlc.arg(id) AND path = 'ai_path' AND result->'needs_approval' = 'true'::jsonb
  AND (sqlc.narg(agent)::text IS NULL OR jsonb_exists(result->'agents', sqlc.narg(agent)::text))
RETURNING *;

-- name: ExpireFindings :many
UPDATE concord.findings
SET result = result || '{"expired": true, "needs_approval": false}'::jsonb
WHERE path = 'ai_path' AND result->'needs_approval' = 'true'::jsonb
  AND created_at < now() - make_interval(secs => sqlc.arg(max_age_seconds)::float8)
RETURNING id, path;

-- name: SetFindingResultField :exec
UPDATE concord.findings SET result = result || sqlc.arg(patch)::jsonb WHERE id = sqlc.arg(id);
