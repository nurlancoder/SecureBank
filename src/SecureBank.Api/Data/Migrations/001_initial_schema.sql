-- =====================================================================
-- SecureBank — ilkin verilənlər bazası sxemi (PostgreSQL 14+)
-- Təhlükəsizlik prinsipi: biznes qaydaları yalnız tətbiqdə deyil,
-- bazada da (CHECK, UNIQUE, FK) qorunur — "defense in depth".
-- =====================================================================

-- 1. İstifadəçilər
CREATE TABLE users (
    id                  UUID         PRIMARY KEY,
    username            VARCHAR(30)  NOT NULL,
    full_name           VARCHAR(100) NOT NULL,
    password_hash       TEXT         NOT NULL,              -- PBKDF2 (ASP.NET Core Identity PasswordHasher v3)
    role                VARCHAR(20)  NOT NULL,
    failed_login_count  INT          NOT NULL DEFAULT 0,
    lockout_end         TIMESTAMPTZ  NULL,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT ck_users_role CHECK (role IN ('Customer', 'Admin', 'Auditor'))
);
CREATE UNIQUE INDEX ux_users_username ON users (lower(username));

-- 2. Bank hesabları
CREATE TABLE accounts (
    id              UUID          PRIMARY KEY,
    account_number  VARCHAR(28)   NOT NULL UNIQUE,         -- AZ IBAN formatı (28 simvol)
    owner_id        UUID          NOT NULL REFERENCES users (id),
    currency        CHAR(3)       NOT NULL DEFAULT 'AZN',
    balance         NUMERIC(18,2) NOT NULL DEFAULT 0,
    status          VARCHAR(10)   NOT NULL DEFAULT 'Active',
    daily_limit     NUMERIC(18,2) NOT NULL DEFAULT 5000,
    version         BIGINT        NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ   NOT NULL DEFAULT now(),
    -- Son müdafiə xətti: balans heç vaxt mənfi ola bilməz
    CONSTRAINT ck_accounts_balance_non_negative CHECK (balance >= 0),
    CONSTRAINT ck_accounts_status   CHECK (status IN ('Active', 'Frozen', 'Closed')),
    CONSTRAINT ck_accounts_currency CHECK (currency IN ('AZN', 'USD', 'EUR')),
    CONSTRAINT ck_accounts_daily_limit CHECK (daily_limit > 0)
);
CREATE INDEX ix_accounts_owner ON accounts (owner_id);

-- 3. Köçürmələr
CREATE TABLE transfers (
    id               UUID          PRIMARY KEY,
    from_account_id  UUID          NOT NULL REFERENCES accounts (id),
    to_account_id    UUID          NOT NULL REFERENCES accounts (id),
    amount           NUMERIC(18,2) NOT NULL,
    currency         CHAR(3)       NOT NULL,
    description      VARCHAR(140)  NULL,
    status           VARCHAR(12)   NOT NULL DEFAULT 'Completed',
    initiated_by     UUID          NOT NULL REFERENCES users (id),
    idempotency_key  VARCHAR(64)   NULL,
    created_at       TIMESTAMPTZ   NOT NULL DEFAULT now(),
    CONSTRAINT ck_transfers_amount_positive CHECK (amount > 0),
    CONSTRAINT ck_transfers_distinct_accounts CHECK (from_account_id <> to_account_id),
    CONSTRAINT ck_transfers_status CHECK (status IN ('Completed', 'Reversed'))
);
CREATE INDEX ix_transfers_from ON transfers (from_account_id, created_at DESC);
CREATE INDEX ix_transfers_to   ON transfers (to_account_id, created_at DESC);
-- Eyni istifadəçi + eyni Idempotency-Key => yalnız bir köçürmə
CREATE UNIQUE INDEX ux_transfers_idempotency ON transfers (initiated_by, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

-- 4. Mühasibat jurnalı (double-entry ledger): hər köçürmə = 1 debit + 1 kredit
CREATE TABLE ledger_entries (
    id             BIGSERIAL     PRIMARY KEY,
    account_id     UUID          NOT NULL REFERENCES accounts (id),
    transfer_id    UUID          NULL REFERENCES transfers (id),
    entry_type     VARCHAR(10)   NOT NULL,
    amount         NUMERIC(18,2) NOT NULL,
    balance_after  NUMERIC(18,2) NOT NULL,
    description    VARCHAR(140)  NULL,
    created_at     TIMESTAMPTZ   NOT NULL DEFAULT now(),
    CONSTRAINT ck_ledger_type   CHECK (entry_type IN ('Debit', 'Credit')),
    CONSTRAINT ck_ledger_amount CHECK (amount > 0),
    CONSTRAINT ck_ledger_balance_after CHECK (balance_after >= 0)
);
CREATE INDEX ix_ledger_account ON ledger_entries (account_id, created_at DESC);

-- 5. Idempotency qeydləri: təkrar sorğuya ilk cavab eynilə qaytarılır.
--    Açar istifadəçi üzrə unikaldır və təkrar istifadə edilə bilməz (hər əməliyyat üçün yeni UUID).
CREATE TABLE idempotency_records (
    user_id          UUID          NOT NULL REFERENCES users (id),
    idem_key         VARCHAR(64)   NOT NULL,
    endpoint         VARCHAR(100)  NOT NULL,
    request_hash     CHAR(64)      NOT NULL,              -- SHA-256(sorğunun kanonik forması)
    response_status  INT           NULL,
    response_body    TEXT          NULL,
    resource_id      UUID          NULL,
    created_at       TIMESTAMPTZ   NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, idem_key)
);

-- 6. Maliyyə audit jurnalı (HMAC hash zənciri ilə dəyişdirilməyə qarşı qorunur)
CREATE TABLE audit_logs (
    id           BIGSERIAL     PRIMARY KEY,
    occurred_at  TIMESTAMPTZ   NOT NULL,
    user_id      UUID          NULL,
    username     VARCHAR(30)   NULL,
    action       VARCHAR(50)   NOT NULL,
    entity_type  VARCHAR(30)   NULL,
    entity_id    VARCHAR(64)   NULL,
    ip_address   VARCHAR(45)   NULL,
    success      BOOLEAN       NOT NULL,
    details      TEXT          NULL,
    prev_hash    CHAR(64)      NOT NULL,
    hash         CHAR(64)      NOT NULL
);
CREATE INDEX ix_audit_occurred ON audit_logs (occurred_at DESC);
CREATE INDEX ix_audit_user ON audit_logs (user_id, occurred_at DESC);
