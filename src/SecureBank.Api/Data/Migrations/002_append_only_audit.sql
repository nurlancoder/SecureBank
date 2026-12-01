-- =====================================================================
-- Audit və mühasibat jurnalları yalnız əlavə edilə bilər (append-only).
-- UPDATE / DELETE cəhdi bazanın özü tərəfindən rədd edilir.
-- (Tam DB administratoru trigger-i söndürə bilər — buna qarşı ikinci
--  qat HMAC hash zənciridir: /api/admin/audit-logs/verify)
-- =====================================================================
CREATE OR REPLACE FUNCTION fn_block_modification() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'Table % is append-only: % is not allowed', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_logs_append_only
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION fn_block_modification();

CREATE TRIGGER trg_ledger_entries_append_only
    BEFORE UPDATE OR DELETE ON ledger_entries
    FOR EACH ROW EXECUTE FUNCTION fn_block_modification();
