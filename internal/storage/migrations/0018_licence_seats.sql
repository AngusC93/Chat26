-- Accounts that have signed in, in order, for the licence's user cap:
-- seats go to accounts in the order they first signed in.
CREATE TABLE licence_seats (
    account    text PRIMARY KEY,
    first_seen timestamptz NOT NULL DEFAULT now()
);
