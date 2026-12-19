-- aidw:pre-deploy
-- (Additive only -- a new table and a CHECK widened by one value -- so deploy.yml applies it before the
-- bicep revision swap while the old agent still serves: db_migrate --pre-deploy. The old agent writes
-- only the history sections it always did, and each still passes.)
--
-- Repo config values: dbo.repo_config_secrets holds one platform-held secret per (owner, repo,
-- env_name), AES-GCM encrypted by the agent (config_secrets.py) before it reaches SQL. ciphertext is
-- nonce || sealed bytes, bound to its own row through the AAD "owner/repo/env_name"; key_id is the first
-- 16 hex chars of SHA-256 of the key that sealed it, so a rotated key reads as "not set" instead of
-- failing. Write-only: no API response, log or history row ever carries a value.
--
-- dbo.repo_auth_settings_history's section CHECK gains 'config' (a secret was set or cleared; the row
-- carries {name, set} only). Dropped and re-added under the same name, only while it doesn't already
-- admit the new value.
--
-- Guarded so a re-run is a no-op. One batch (db_migrate runs each file as one).
IF OBJECT_ID('dbo.repo_config_secrets', 'U') IS NULL
    CREATE TABLE dbo.repo_config_secrets (
        owner      NVARCHAR(255)  NOT NULL,
        repo       NVARCHAR(255)  NOT NULL,
        env_name   NVARCHAR(128)  NOT NULL,
        ciphertext VARBINARY(MAX) NOT NULL,
        key_id     CHAR(16)       NOT NULL,
        set_by     NVARCHAR(255)  NOT NULL,
        set_at     DATETIME2(0)   NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_repo_config_secrets PRIMARY KEY (owner, repo, env_name)
    );

IF EXISTS (SELECT 1 FROM sys.check_constraints
           WHERE name = 'CK_repo_auth_settings_history_section'
             AND parent_object_id = OBJECT_ID('dbo.repo_auth_settings_history')
             AND CHARINDEX('''config''', definition) = 0)
    ALTER TABLE dbo.repo_auth_settings_history DROP CONSTRAINT CK_repo_auth_settings_history_section;
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints
               WHERE name = 'CK_repo_auth_settings_history_section'
                 AND parent_object_id = OBJECT_ID('dbo.repo_auth_settings_history'))
    ALTER TABLE dbo.repo_auth_settings_history ADD CONSTRAINT CK_repo_auth_settings_history_section CHECK (section IN (
        'auth_mode', 'anonymous_routes', 'roles', 'test_users',
        'posture_decision', 'posture_ack', 'detected_auth', 'access_loosening', 'config'));
