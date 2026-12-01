-- =====================================================================
-- Production üçün minimal imtiyaz (least privilege) tövsiyəsi.
-- Miqrasiyalar ayrıca "securebank_migrator" rolu ilə icra olunur,
-- tətbiq isə yalnız DML hüququ olan "securebank_app" rolu ilə qoşulur.
-- =====================================================================
CREATE ROLE securebank_app LOGIN PASSWORD :'app_password';

GRANT CONNECT ON DATABASE securebank TO securebank_app;
GRANT USAGE ON SCHEMA public TO securebank_app;

-- Əsas cədvəllər: oxu / əlavə / yeniləmə (DELETE yoxdur)
GRANT SELECT, INSERT, UPDATE ON users, accounts, transfers, idempotency_records TO securebank_app;

-- Audit və ledger: YALNIZ oxu və əlavə (append-only)
GRANT SELECT, INSERT ON audit_logs, ledger_entries TO securebank_app;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq, ledger_entries_id_seq TO securebank_app;

-- Demo cədvəlinə Production-da heç bir hüquq verilmir.
REVOKE ALL ON demo_vulnerable_transfers FROM securebank_app;
