-- Subscription requests waiting for the user (RFC 6121 §3.1.3). They are not
-- roster items: the contact appears in the roster only once the user acts.
CREATE TABLE presence_pending (
    owner       text NOT NULL,          -- bare JID of the user asked
    contact     text NOT NULL,          -- bare JID asking
    stanza      text NOT NULL,          -- the request as received, redelivered at login
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner, contact)
);
