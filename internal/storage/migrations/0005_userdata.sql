-- Small per-account documents: vCards, private XML, PEP items.
CREATE TABLE user_data (
    owner       text  NOT NULL,   -- bare JID
    kind        text  NOT NULL,   -- e.g. 'vcard'
    key         text  NOT NULL DEFAULT '',
    value       bytea NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner, kind, key)
);
