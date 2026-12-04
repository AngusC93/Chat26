-- Messages kept for users who are offline (XEP-0160). Deleted once delivered.
CREATE TABLE offline_messages (
    id          bigserial PRIMARY KEY,
    owner       text NOT NULL,   -- bare JID
    stanza      text NOT NULL,   -- with its <delay/> stamp
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX offline_messages_owner_idx ON offline_messages (owner, id);
