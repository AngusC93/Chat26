-- Admin UI sessions (backend-for-frontend). The browser holds only an opaque
-- random token in an HttpOnly cookie; the table stores its SHA-256.
CREATE TABLE admin_sessions (
    token_hash   bytea       PRIMARY KEY,
    subject      text        NOT NULL,          -- OIDC subject
    name         text        NOT NULL DEFAULT '',
    email        text        NOT NULL DEFAULT '',
    role         text        NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    ip           inet,
    user_agent   text        NOT NULL DEFAULT '',
    id_token     text        NOT NULL DEFAULT '', -- id_token_hint for RP-initiated logout
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX admin_sessions_expires_idx ON admin_sessions (expires_at);
CREATE INDEX admin_sessions_subject_idx ON admin_sessions (subject);

CREATE INDEX audit_log_action_idx ON audit_log (action, at DESC);

-- Display names next to the stable (but often opaque) OIDC subject.
ALTER TABLE config_versions ADD COLUMN author_name text NOT NULL DEFAULT '';
ALTER TABLE audit_log ADD COLUMN actor_name text NOT NULL DEFAULT '';
