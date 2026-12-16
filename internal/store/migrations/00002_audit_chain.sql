-- +goose Up
ALTER TABLE concord.audit
    ADD COLUMN actor jsonb CHECK (actor IS NULL OR jsonb_typeof(actor) = 'object'),
    ADD COLUMN chain_position bigint,
    ADD COLUMN prev_hash text,
    ADD COLUMN hash text;

CREATE TABLE concord.audit_head (
    singleton boolean PRIMARY KEY CHECK (singleton),
    last_position bigint NOT NULL,
    last_hash text NOT NULL
);

INSERT INTO concord.audit_head VALUES (true, 0, '');

-- +goose StatementBegin
CREATE FUNCTION concord.audit_digest(entry concord.audit)
RETURNS text
LANGUAGE sql
STABLE
SET search_path = pg_catalog
AS $$
    SELECT encode(sha256(convert_to(jsonb_build_array(
        entry.id, entry.chain_position, entry.finding_id, entry.path, entry.reason,
        entry.agent, entry.correlation_id, extract(epoch FROM entry.created_at),
        entry.actor, entry.prev_hash
    )::text, 'UTF8')), 'hex');
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
DECLARE
    entry concord.audit;
    position bigint := 0;
    previous_hash text := '';
BEGIN
    FOR entry IN SELECT * FROM concord.audit ORDER BY id LOOP
        position := position + 1;
        entry.chain_position := position;
        entry.prev_hash := previous_hash;
        entry.hash := concord.audit_digest(entry);
        UPDATE concord.audit
        SET chain_position = entry.chain_position, prev_hash = entry.prev_hash, hash = entry.hash
        WHERE id = entry.id;
        previous_hash := entry.hash;
    END LOOP;
    UPDATE concord.audit_head SET last_position = position, last_hash = previous_hash;
END;
$$;
-- +goose StatementEnd

ALTER TABLE concord.audit
    ALTER COLUMN chain_position SET NOT NULL,
    ALTER COLUMN prev_hash SET NOT NULL,
    ALTER COLUMN hash SET NOT NULL,
    ADD CONSTRAINT audit_chain_position_unique UNIQUE (chain_position);

DROP INDEX concord.audit_finding_idx;
CREATE INDEX audit_finding_idx ON concord.audit (finding_id, chain_position DESC);

-- +goose StatementBegin
CREATE FUNCTION concord.chain_audit_insert()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    SELECT last_position + 1, last_hash INTO STRICT NEW.chain_position, NEW.prev_hash
    FROM concord.audit_head
    WHERE singleton
    FOR UPDATE;

    NEW.hash := concord.audit_digest(NEW);
    UPDATE concord.audit_head
    SET last_position = NEW.chain_position, last_hash = NEW.hash
    WHERE singleton;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_chain_insert
BEFORE INSERT ON concord.audit
FOR EACH ROW EXECUTE FUNCTION concord.chain_audit_insert();

-- +goose Down
DROP TRIGGER audit_chain_insert ON concord.audit;
DROP FUNCTION concord.chain_audit_insert();
DROP FUNCTION concord.audit_digest(concord.audit);
DROP INDEX concord.audit_finding_idx;
CREATE INDEX audit_finding_idx ON concord.audit (finding_id, id DESC);
ALTER TABLE concord.audit
    DROP COLUMN actor,
    DROP COLUMN chain_position,
    DROP COLUMN prev_hash,
    DROP COLUMN hash;
DROP TABLE concord.audit_head;
