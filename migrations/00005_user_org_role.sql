-- +goose Up

-- Separate organization-level capabilities (creating environments, provisioning user
-- accounts, managing org roles, and verifying the global audit hash chain) from
-- environment-scoped memberships.
ALTER TABLE users
    ADD COLUMN org_role TEXT NOT NULL DEFAULT 'member',
    ADD CONSTRAINT users_org_role_check
        CHECK (org_role IN ('member', 'org_admin'));

CREATE INDEX users_org_admin_idx
    ON users (id)
    WHERE org_role = 'org_admin';

