-- HTTP upload (XEP-0363). The bytes are on disk under file_transfer.storage_path.
CREATE TABLE uploads (
    id            text   PRIMARY KEY,   -- 128-bit random, hex
    owner         text   NOT NULL,      -- bare JID
    name          text   NOT NULL,
    size          bigint NOT NULL,
    content_type  text   NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX uploads_owner_idx ON uploads (owner);
