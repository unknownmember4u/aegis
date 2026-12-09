-- +goose Up

-- Allow user- and system-level audit entries (e.g., bootstrap, login, failed login,
-- logout, and global authorization denials) without requiring an environment scope.
ALTER TABLE audit_entries
    ALTER COLUMN environment_id DROP NOT NULL;

