-- Personal eventing (XEP-0163): per-account pubsub nodes and items.
CREATE TABLE pep_nodes (
    owner      text    NOT NULL,   -- bare JID
    node       text    NOT NULL,
    access     text    NOT NULL DEFAULT 'presence',
    max_items  integer NOT NULL DEFAULT 1,   -- 0: no limit beyond the server cap
    PRIMARY KEY (owner, node)
);
CREATE TABLE pep_items (
    owner      text   NOT NULL,
    node       text   NOT NULL,
    id         text   NOT NULL,
    payload    text   NOT NULL,
    published  timestamptz NOT NULL DEFAULT now(),
    seq        bigserial,      -- publish order; a republished item moves to the end
    PRIMARY KEY (owner, node, id),
    FOREIGN KEY (owner, node) REFERENCES pep_nodes (owner, node) ON DELETE CASCADE
);
CREATE INDEX pep_items_order_idx ON pep_items (owner, node, seq);
