-- Persistent group chat rooms (XEP-0045). Occupants and history live in memory.
CREATE TABLE muc_rooms (
    jid           text  PRIMARY KEY,         -- room@conference.example.com
    config        jsonb NOT NULL,
    affiliations  jsonb NOT NULL DEFAULT '{}', -- bare JID -> owner|admin|member|outcast
    subject       text  NOT NULL DEFAULT '',
    subject_from  text  NOT NULL DEFAULT '',
    secret        bytea NOT NULL,             -- occupant-id salt (XEP-0421)
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
