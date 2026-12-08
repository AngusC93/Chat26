-- The equipment an audit entry came from (ISM-0585): the Chat26 host that
-- wrote it. xmppd sets xmppd.host on every database connection (log.host in
-- the bootstrap file, or the machine's host name); the default takes it
-- from there, so every writer is covered without passing it along. A
-- connection that did not set it (psql, say) records NULL.

-- Two steps: a default given in ADD COLUMN would be written into every
-- existing entry (from the migrating connection's xmppd.host), which they
-- were not hashed with. Added afterwards, it applies to new entries only.
ALTER TABLE audit_log ADD COLUMN host text;
ALTER TABLE audit_log ALTER COLUMN host SET DEFAULT nullif(current_setting('xmppd.host', true), '');

-- The hash now covers host as well. host is appended only when it is set,
-- so entries written before this migration (host NULL) hash exactly as they
-- did and the chain still verifies. Setting host on such an entry, or
-- clearing it on a newer one, changes the hash.
CREATE OR REPLACE FUNCTION audit_log_hash(prev bytea, e audit_log) RETURNS bytea
LANGUAGE sql IMMUTABLE AS $$
    SELECT sha256(coalesce(prev, ''::bytea) || convert_to(concat_ws(',',
        quote_nullable(e.id::text),
        quote_nullable((e.at AT TIME ZONE 'UTC')::text),
        quote_nullable(e.actor),
        quote_nullable(e.actor_name),
        quote_nullable(e.actor_ip::text),
        quote_nullable(e.action),
        quote_nullable(e.target),
        quote_nullable(e.before::text),
        quote_nullable(e.after::text),
        CASE WHEN e.host IS NOT NULL THEN 'host=' || quote_literal(e.host) END), 'UTF8'))
$$;
