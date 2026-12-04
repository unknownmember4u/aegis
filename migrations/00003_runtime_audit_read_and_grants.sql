-- +goose Up

-- Ensure runtime role has least-privilege access to Stage 1 foundation tables.
GRANT SELECT, INSERT, UPDATE
    ON TABLE users, environments, enrolment_tokens
    TO aegis_app;

GRANT SELECT, INSERT, UPDATE, DELETE
    ON TABLE environment_memberships, sessions
    TO aegis_app;

-- Prevent the runtime role from creating arbitrary objects in public.
REVOKE CREATE ON SCHEMA public FROM PUBLIC, aegis_app;

-- Expose a read-only view of the singleton chain head so the runtime audit
-- verifier can check chain-head consistency without direct privileges on
-- audit_chain_heads.
CREATE VIEW audit_chain_head_status AS
SELECT
    singleton,
    last_entry_id,
    last_hash,
    updated_at
FROM public.audit_chain_heads;

REVOKE ALL ON TABLE audit_chain_head_status FROM PUBLIC, aegis_app;
GRANT SELECT ON TABLE audit_chain_head_status TO aegis_app;

