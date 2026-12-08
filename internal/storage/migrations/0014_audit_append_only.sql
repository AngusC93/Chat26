-- The audit log is append-only (ISM-1815, 1985): rows can be added and read,
-- never changed or removed, by Chat26 or anything else using its role.
--
-- The trigger refuses UPDATE, DELETE and TRUNCATE for every role, the
-- table's owner included; removing it takes a schema change (DROP TRIGGER),
-- which the database's own audit logging should record. The REVOKE also
-- takes the privileges away from the role that runs this migration. A
-- deployment that runs migrations under a separate owner role should grant
-- Chat26's role only SELECT and INSERT on audit_log.
CREATE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % refused', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM CURRENT_USER;
