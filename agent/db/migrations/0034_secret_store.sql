-- aidw:pre-deploy
-- Platform secrets in the database (public-release design D15, agent/src/secret_store.py): the org's
-- coding-agent credential and each user's GitHub token pair, AES-GCM sealed under
-- AIDW_CONFIG_SECRET_KEY by config_secrets' primitive (AAD = "scope/name", so a ciphertext copied
-- onto another row fails to decrypt). Replaces the org credential Key Vault and the GitHub link
-- vault: no product code reads a vault any more.
--
-- provenance_keys: the provenance record's MAC key (design section T, D9), a PLAIN row -- it protects
-- nothing from a process that already holds the config key, and it must not depend on that key (a
-- rotation or an absent key must never invalidate history). Generated once on first use with
-- MERGE WITH (HOLDLOCK), so two replicas booting together agree on one key; `kid` names it on every
-- record line.
--
-- Additive only (two new tables), so deploy.yml applies it before the revision swap.
IF OBJECT_ID('dbo.platform_secrets', 'U') IS NULL
CREATE TABLE dbo.platform_secrets (
    scope       NVARCHAR(32)   NOT NULL,
    name        NVARCHAR(128)  NOT NULL,
    ciphertext  VARBINARY(MAX) NOT NULL,
    key_id      NVARCHAR(16)   NOT NULL,
    set_by      NVARCHAR(255)  NULL,
    set_at      DATETIME2(0)   NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_platform_secrets PRIMARY KEY (scope, name)
);

IF OBJECT_ID('dbo.provenance_keys', 'U') IS NULL
CREATE TABLE dbo.provenance_keys (
    kid         NVARCHAR(16)   NOT NULL CONSTRAINT PK_provenance_keys PRIMARY KEY,
    mac_key     VARBINARY(32)  NOT NULL,
    created_at  DATETIME2(0)   NOT NULL DEFAULT SYSUTCDATETIME()
);
