-- +goose Up

-- Local AEGIS user accounts.
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT users_status_check
        CHECK (status IN ('active', 'disabled')),

    CONSTRAINT users_email_not_empty
        CHECK (length(trim(email)) > 0),

    CONSTRAINT users_password_hash_not_empty
        CHECK (length(trim(password_hash)) > 0)
);

CREATE UNIQUE INDEX users_email_lower_unique
    ON users (LOWER(email));


-- Environments isolate resources and permissions.
CREATE TABLE environments (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT environments_name_not_empty
        CHECK (length(trim(name)) > 0),

    CONSTRAINT environments_slug_not_empty
        CHECK (length(trim(slug)) > 0),

    CONSTRAINT environments_status_check
        CHECK (status IN ('active', 'disabled')),

    CONSTRAINT environments_slug_unique
        UNIQUE (slug)
);


-- Permissions are scoped to an individual environment.
CREATE TABLE environment_memberships (
    user_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    role TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (user_id, environment_id),

    CONSTRAINT memberships_user_fk
        FOREIGN KEY (user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT memberships_environment_fk
        FOREIGN KEY (environment_id)
        REFERENCES environments (id)
        ON DELETE RESTRICT,

    CONSTRAINT memberships_role_check
        CHECK (role IN ('viewer', 'operator', 'approver', 'admin'))
);

CREATE INDEX memberships_environment_role_idx
    ON environment_memberships (environment_id, role);


-- Only the SHA-256 hash of a session token is stored.
CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID NOT NULL,
    token_hash BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,

    CONSTRAINT sessions_user_fk
        FOREIGN KEY (user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT sessions_token_hash_unique
        UNIQUE (token_hash),

    CONSTRAINT sessions_token_hash_length
        CHECK (octet_length(token_hash) = 32),

    CONSTRAINT sessions_expiry_check
        CHECK (expires_at > created_at)
);

CREATE INDEX sessions_user_id_idx
    ON sessions (user_id);

CREATE INDEX sessions_expiry_idx
    ON sessions (expires_at)
    WHERE revoked_at IS NULL;


-- Single-use Scout enrolment tokens.
-- Raw token values must never be persisted.
CREATE TABLE enrolment_tokens (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    environment_id UUID NOT NULL,
    created_by UUID NOT NULL,
    token_hash BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,

    CONSTRAINT enrolment_tokens_environment_fk
        FOREIGN KEY (environment_id)
        REFERENCES environments (id)
        ON DELETE RESTRICT,

    CONSTRAINT enrolment_tokens_creator_fk
        FOREIGN KEY (created_by)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT enrolment_tokens_hash_unique
        UNIQUE (token_hash),

    CONSTRAINT enrolment_tokens_hash_length
        CHECK (octet_length(token_hash) = 32),

    CONSTRAINT enrolment_tokens_expiry_check
        CHECK (expires_at > created_at)
);

CREATE INDEX enrolment_tokens_environment_idx
    ON enrolment_tokens (environment_id);

CREATE INDEX enrolment_tokens_expiry_idx
    ON enrolment_tokens (expires_at)
    WHERE used_at IS NULL AND revoked_at IS NULL;
