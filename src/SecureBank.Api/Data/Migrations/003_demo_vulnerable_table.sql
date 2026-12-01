-- =====================================================================
-- YALNIZ DƏRS NÜMAYİŞİ ÜÇÜN: "sadəlövh" (zəif) köçürmə implementasiyasının
-- istifadə etdiyi məhdudiyyətsiz cədvəl. Təhlükəsiz API bu cədvəldən istifadə etmir.
-- Zəif endpoint-lər Production-da həmişə söndürülüdür.
-- =====================================================================
CREATE TABLE demo_vulnerable_transfers (
    id               UUID PRIMARY KEY,
    from_account_id  UUID NOT NULL,
    to_account_id    UUID NOT NULL,
    amount           NUMERIC(18,2) NOT NULL,   -- ❌ CHECK (amount > 0) yoxdur
    description      TEXT NULL,
    initiated_by     UUID NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
