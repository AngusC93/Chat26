-- A hash chain over the audit log (ISM-1815, 1985): each entry's hash covers
-- the previous entry's hash and its own contents, so changing or removing
-- an entry, or putting one in between, breaks the chain from that entry on.
-- AuditStore.Verify (Chat26 admin verify-audit) recomputes it.
--
-- The hash is computed here, in the database, so every writer is covered.
-- Entries are chained in id order; the trigger assigns the id itself while
-- holding a lock, so concurrent writers cannot interleave the two orders.

ALTER TABLE audit_log ADD COLUMN hash bytea;

-- audit_log_hash is the entry's hash given the previous entry's (NULL for
-- the first). Every field is quoted, NULLs included, so no two different
-- entries serialise alike; times are in UTC whatever the session's zone.
CREATE FUNCTION audit_log_hash(prev bytea, e audit_log) RETURNS bytea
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
        quote_nullable(e.after::text)), 'UTF8'))
$$;

-- Existing entries, in order (the append-only protections are paused for it:
-- this transaction is the only one that can update the column).
GRANT UPDATE (hash) ON audit_log TO CURRENT_USER;
ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete;
DO $$
DECLARE
    r audit_log;
    prev bytea;
BEGIN
    FOR r IN SELECT * FROM audit_log ORDER BY id LOOP
        prev := audit_log_hash(prev, r);
        UPDATE audit_log SET hash = prev WHERE id = r.id;
    END LOOP;
END;
$$;
ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete;
REVOKE UPDATE ON audit_log FROM CURRENT_USER;

CREATE FUNCTION audit_log_chain() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    prev bytea;
BEGIN
    -- One writer at a time: the lock is held until this transaction ends,
    -- and the next writer then sees this entry as the last.
    PERFORM pg_advisory_xact_lock(7381932001);
    NEW.id := nextval(pg_get_serial_sequence('audit_log', 'id'));
    SELECT hash INTO prev FROM audit_log ORDER BY id DESC LIMIT 1;
    NEW.hash := audit_log_hash(prev, NEW);
    RETURN NEW;
END;
$$;

CREATE TRIGGER audit_log_chain BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_chain();

ALTER TABLE audit_log ALTER COLUMN hash SET NOT NULL;
