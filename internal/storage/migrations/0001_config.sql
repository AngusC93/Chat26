-- Versioned runtime configuration. Rows are append-only. A rollback creates a
-- new version that copies an old document.
CREATE TABLE config_versions (
    id          bigserial   PRIMARY KEY,
    doc         jsonb       NOT NULL,
    author      text        NOT NULL,          -- OIDC subject, or "break-glass" / "bootstrap"
    comment     text        NOT NULL DEFAULT '',
    based_on    bigint      REFERENCES config_versions (id),
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Single-row pointer to the active version.
CREATE TABLE config_active (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version_id  bigint  NOT NULL REFERENCES config_versions (id),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Audit log for every admin action, written in the same transaction as the change.
CREATE TABLE audit_log (
    id          bigserial   PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    actor       text        NOT NULL,
    actor_ip    inet,
    action      text        NOT NULL,          -- e.g. config.update, config.rollback, session.kick
    target      text        NOT NULL DEFAULT '',
    before      jsonb,
    after       jsonb
);
CREATE INDEX audit_log_at_idx ON audit_log (at DESC);
CREATE INDEX audit_log_actor_idx ON audit_log (actor, at DESC);
