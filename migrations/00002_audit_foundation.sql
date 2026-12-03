-- +goose Up

-- SHA-256 support for audit-chain integrity.
CREATE EXTENSION IF NOT EXISTS pgcrypto;


-- One serialized chain for all AEGIS audit entries.
CREATE TABLE audit_chain_heads (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE,
    last_entry_id UUID,
    last_hash BYTEA,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT audit_chain_heads_singleton_check
        CHECK (singleton = TRUE),

    CONSTRAINT audit_chain_heads_hash_length
        CHECK (last_hash IS NULL OR octet_length(last_hash) = 32)
);

INSERT INTO audit_chain_heads (singleton)
VALUES (TRUE);


-- Append-only record of security and operational events.
CREATE TABLE audit_entries (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),

    environment_id UUID NOT NULL,
    actor_user_id UUID,

    event_type TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,

    outcome TEXT NOT NULL,
    correlation_id UUID,

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    previous_hash BYTEA NOT NULL,
    entry_hash BYTEA NOT NULL,

    CONSTRAINT audit_entries_environment_fk
        FOREIGN KEY (environment_id)
        REFERENCES environments (id)
        ON DELETE RESTRICT,

    CONSTRAINT audit_entries_actor_fk
        FOREIGN KEY (actor_user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT audit_entries_event_type_not_empty
        CHECK (length(trim(event_type)) > 0),

    CONSTRAINT audit_entries_target_type_not_empty
        CHECK (target_type IS NULL OR length(trim(target_type)) > 0),

    CONSTRAINT audit_entries_outcome_check
        CHECK (outcome IN ('success', 'failure', 'denied', 'pending')),

    CONSTRAINT audit_entries_details_object
        CHECK (jsonb_typeof(details) = 'object'),

    CONSTRAINT audit_entries_previous_hash_length
        CHECK (octet_length(previous_hash) = 32),

    CONSTRAINT audit_entries_entry_hash_length
        CHECK (octet_length(entry_hash) = 32),

    CONSTRAINT audit_entries_entry_hash_unique
        UNIQUE (entry_hash)
);

CREATE INDEX audit_entries_environment_time_idx
    ON audit_entries (environment_id, occurred_at DESC);

CREATE INDEX audit_entries_actor_time_idx
    ON audit_entries (actor_user_id, occurred_at DESC);

CREATE INDEX audit_entries_event_type_time_idx
    ON audit_entries (event_type, occurred_at DESC);

CREATE INDEX audit_entries_correlation_id_idx
    ON audit_entries (correlation_id)
    WHERE correlation_id IS NOT NULL;


-- Generate the next hash and advance the chain head atomically.
-- +goose StatementBegin
CREATE FUNCTION maintain_audit_hash_chain()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_previous_hash BYTEA;
    v_zero_hash BYTEA := decode(repeat('00', 32), 'hex');
    v_hash_payload JSONB;
BEGIN
    SELECT last_hash
      INTO v_previous_hash
      FROM public.audit_chain_heads
     WHERE singleton = TRUE
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Audit chain head is missing';
    END IF;

    NEW.previous_hash := COALESCE(v_previous_hash, v_zero_hash);

    v_hash_payload := jsonb_build_array(
        NEW.id,
        NEW.occurred_at,
        NEW.environment_id,
        NEW.actor_user_id,
        NEW.event_type,
        NEW.target_type,
        NEW.target_id,
        NEW.outcome,
        NEW.correlation_id,
        NEW.details,
        encode(NEW.previous_hash, 'hex')
    );

    NEW.entry_hash := digest(
        convert_to(v_hash_payload::TEXT, 'UTF8'),
        'sha256'
    );

    UPDATE public.audit_chain_heads
       SET last_entry_id = NEW.id,
           last_hash = NEW.entry_hash,
           updated_at = NEW.occurred_at
     WHERE singleton = TRUE;

    RETURN NEW;
END;
$$;
-- +goose StatementEnd


-- Reject attempts to modify or delete existing audit entries.
-- +goose StatementBegin
CREATE FUNCTION reject_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Audit entries are append-only; operation % is forbidden',
        TG_OP;
END;
$$;
-- +goose StatementEnd


CREATE TRIGGER audit_entries_hash_chain_trigger
    BEFORE INSERT ON audit_entries
    FOR EACH ROW
    EXECUTE FUNCTION maintain_audit_hash_chain();

CREATE TRIGGER audit_entries_immutable_trigger
    BEFORE UPDATE OR DELETE ON audit_entries
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_mutation();


-- Runtime access: read and append only.
GRANT SELECT, INSERT ON TABLE audit_entries TO aegis_app;

-- The runtime account must never manage the chain head.
REVOKE ALL ON TABLE audit_chain_heads FROM PUBLIC, aegis_app;

-- Explicitly deny mutation privileges on audit entries.
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
    ON TABLE audit_entries
    FROM PUBLIC, aegis_app;

-- Trigger functions are not application APIs.
REVOKE ALL ON FUNCTION maintain_audit_hash_chain() FROM PUBLIC;
REVOKE ALL ON FUNCTION reject_audit_mutation() FROM PUBLIC;
