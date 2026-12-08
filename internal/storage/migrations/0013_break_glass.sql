-- One-time sign-in codes for the admin console, issued by `chat26 admin
-- login` when the identity provider cannot be used. Stored hashed.
CREATE TABLE break_glass_codes (
    code_hash    bytea PRIMARY KEY,
    role         text NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    reason       text NOT NULL,
    issued_by    text NOT NULL,
    session_ttl  interval NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
