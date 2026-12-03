-- Contact lists (RFC 6121 §2). owner and contact are bare JIDs.
CREATE TABLE roster_items (
    owner         text   NOT NULL,
    contact       text   NOT NULL,
    name          text   NOT NULL DEFAULT '',
    subscription  text   NOT NULL DEFAULT 'none' CHECK (subscription IN ('none', 'to', 'from', 'both')),
    ask           text   NOT NULL DEFAULT ''     CHECK (ask IN ('', 'subscribe')),
    groups        text[] NOT NULL DEFAULT '{}',
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner, contact)
);
-- Reverse lookups ("who has me in their roster") for presence fan-out.
CREATE INDEX roster_items_contact_idx ON roster_items (contact);
