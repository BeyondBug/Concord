-- +goose Up
-- One finding per violation (step 16): a stable fingerprint, where it is,
-- and its triage state. Scanner findings start on the pending path until
-- triage (step 17) routes them.
ALTER TABLE concord.findings DROP CONSTRAINT findings_path_check;
ALTER TABLE concord.findings
    ADD CONSTRAINT findings_path_check CHECK (path IN ('pending', 'fast_path', 'ai_path')),
    ADD COLUMN fingerprint text UNIQUE CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    ADD COLUMN rule_id text,
    ADD COLUMN start_line integer CHECK (start_line > 0),
    ADD COLUMN end_line integer CHECK (end_line >= start_line),
    ADD COLUMN commit_sha text,
    ADD COLUMN state text NOT NULL DEFAULT 'open'
        CHECK (state IN ('open', 'assigned', 'suppressed', 'false_positive', 'resolved')),
    ADD COLUMN assignee text CHECK (assignee <> ''),
    ADD COLUMN last_seen_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX findings_state_idx ON concord.findings (state, created_at DESC);

-- +goose Down
DROP INDEX concord.findings_state_idx;
DELETE FROM concord.findings WHERE path = 'pending';
ALTER TABLE concord.findings
    DROP COLUMN fingerprint, DROP COLUMN rule_id, DROP COLUMN start_line, DROP COLUMN end_line,
    DROP COLUMN commit_sha, DROP COLUMN state, DROP COLUMN assignee, DROP COLUMN last_seen_at;
ALTER TABLE concord.findings DROP CONSTRAINT findings_path_check;
ALTER TABLE concord.findings ADD CONSTRAINT findings_path_check CHECK (path IN ('fast_path', 'ai_path'));
