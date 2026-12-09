-- +goose Up
CREATE SCHEMA concord;

CREATE TABLE concord.findings (
    id text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9._:-]+$'),
    severity text NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
    artifact text NOT NULL,
    repo text NOT NULL,
    source text NOT NULL,
    path text NOT NULL CHECK (path IN ('fast_path', 'ai_path')),
    agent text,
    result jsonb NOT NULL CHECK (jsonb_typeof(result) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX findings_recent_idx ON concord.findings (created_at DESC, id DESC);

CREATE TABLE concord.audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id text NOT NULL,
    path text NOT NULL,
    reason text NOT NULL,
    agent text,
    correlation_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_finding_idx ON concord.audit (finding_id, id DESC);

CREATE TABLE concord.users (
    issuer text NOT NULL CHECK (issuer <> ''),
    subject text NOT NULL CHECK (subject <> ''),
    display_name text,
    role text NOT NULL DEFAULT 'viewer' CHECK (role IN ('viewer', 'triager', 'admin')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, subject)
);

CREATE TABLE concord.jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('scan', 'sarif_ingest')),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed', 'dead')),
    repository text,
    commit_sha text,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    error text,
    finding_ids text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);

-- +goose Down
DROP TABLE concord.jobs;
DROP TABLE concord.users;
DROP TABLE concord.audit;
DROP TABLE concord.findings;
DROP SCHEMA concord;
