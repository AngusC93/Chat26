-- Address and account bans, managed from the admin console.
CREATE TABLE bans (
    id          bigserial PRIMARY KEY,
    kind        text NOT NULL CHECK (kind IN ('ip', 'account')),
    target      text NOT NULL,      -- CIDR prefix or bare JID
    reason      text NOT NULL DEFAULT '',
    created_by  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz
);

-- Spam and abuse reports from users (XEP-0377).
CREATE TABLE spam_reports (
    id           bigserial PRIMARY KEY,
    reporter     text NOT NULL,
    reported     text NOT NULL,
    reason       text NOT NULL,
    text         text NOT NULL DEFAULT '',
    messages     jsonb NOT NULL DEFAULT '[]',
    created_at   timestamptz NOT NULL DEFAULT now(),
    resolved_at  timestamptz,
    resolved_by  text NOT NULL DEFAULT ''
);
CREATE INDEX spam_reports_open_idx ON spam_reports (id) WHERE resolved_at IS NULL;
