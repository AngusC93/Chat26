-- Message archives (XEP-0313), one per user and per group chat room.
-- id is the stanza-id (XEP-0359): time-ordered, so it is also the sort key.
CREATE TABLE mam_messages (
    archive     text NOT NULL,          -- bare JID of the user or room
    id          text NOT NULL,
    with_bare   text NOT NULL,          -- the other party
    with_full   text NOT NULL,          -- for rooms, the occupant (room@service/nick)
    created_at  timestamptz NOT NULL,
    stanza      text NOT NULL,
    PRIMARY KEY (archive, id)
);
CREATE INDEX mam_messages_with_idx ON mam_messages (archive, with_bare, id);
CREATE INDEX mam_messages_created_idx ON mam_messages (created_at);
