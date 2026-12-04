-- XEP-0484 FAST tokens. Only IDs are stored: a token's value is an HMAC of
-- its ID under a key derived from the bootstrap secrets key.
CREATE TABLE fast_tokens (
    owner       text NOT NULL,      -- bare JID
    agent       text NOT NULL,      -- the client's user-agent id
    id          text NOT NULL,
    mechanism   text NOT NULL,
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    count       bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (owner, id)
);
CREATE INDEX fast_tokens_agent_idx ON fast_tokens (owner, agent, created_at);
