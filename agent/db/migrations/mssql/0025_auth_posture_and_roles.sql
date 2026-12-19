-- aidw:pre-deploy
-- (Additive only -- nullable columns, new tables, an index -- so deploy.yml applies it before the
-- bicep revision swap while the old agent still serves: db_migrate --pre-deploy, R63/R111.)
--
-- Auth Phase 1 (design spec 2026-10-04 §1-§2, plan contract C1): the server-held inputs to the
-- generated app's sign-in posture, and an audit trail for every change to them.
--
-- dbo.repo_auth_settings gains four JSON columns (NVARCHAR(MAX) + json.dumps, like anonymous_routes),
-- all NULL = "never set":
--   roles             role catalog [{value, display_name, description}]. NULL = never saved:
--                     repo_auth_settings.get_roles derives it from the repo's test-user roles until
--                     the next settings save persists it (ruling R1 -- a lazy backfill, so no OPENJSON
--                     here).
--   detected_auth     DetectedAuth {status, kind, tenancy, evidence, evidence_files, signatures,
--                     platform_scaffolded, detected_at, seq}, recorded at tech-stack approval and when
--                     the Tech Stack gate opens. `evidence` is capped at 20 for display;
--                     `evidence_files` is every sign-in file, uncapped -- the set a preserve run keeps
--                     unchanged (R146, R152). Later tickets read THIS, never the repo's
--                     agent-writable tech-stack sidecar (trust rule T1). Written only by a
--                     compare-and-swap on its seq (R115).
--   posture_decision  a repo admin's {posture, decided_by, decided_at, reason, detected_fingerprint,
--                     detection_seq}; it applies only while both still match the stored detection
--                     (plan ruling R55), is written only while that seq is still stored (R115), and is
--                     cleared (NULL, with a "platform" history row) when that detection changes (R26).
--   posture_ack       the one-time post-rollout acknowledgment {acknowledged_by, acknowledged_at,
--                     policy_version}.
--
-- dbo.repo_auth_settings_history is APPEND-ONLY: no code path updates or deletes it. One row per
-- changed section per save; changed_by is the GitHub-verified login ("platform" for detection).
--
-- dbo.repo_access_matrix holds the last VERIFIED route-access matrix per repo. Created now (spec §2);
-- written only from Phase 2, at a passing exit in a blocking mode.
--
-- No data fix (R129): anonymous_routes stored under a mode other than 'anonymous_list' stay as they
-- are. repo_auth_settings.normalize drops them on every read and write (R49); deleting them here
-- would erase an admin's allowlist with no history row.
--
-- Guarded so a re-run (e.g. a lost schema_migrations row) is a no-op. One batch (db_migrate runs each
-- file as one); nothing below reads a column added in the same batch, so no EXEC is needed.
IF COL_LENGTH('dbo.repo_auth_settings', 'roles') IS NULL
    ALTER TABLE dbo.repo_auth_settings ADD roles NVARCHAR(MAX) NULL;
IF COL_LENGTH('dbo.repo_auth_settings', 'detected_auth') IS NULL
    ALTER TABLE dbo.repo_auth_settings ADD detected_auth NVARCHAR(MAX) NULL;
IF COL_LENGTH('dbo.repo_auth_settings', 'posture_decision') IS NULL
    ALTER TABLE dbo.repo_auth_settings ADD posture_decision NVARCHAR(MAX) NULL;
IF COL_LENGTH('dbo.repo_auth_settings', 'posture_ack') IS NULL
    ALTER TABLE dbo.repo_auth_settings ADD posture_ack NVARCHAR(MAX) NULL;

IF OBJECT_ID('dbo.repo_auth_settings_history', 'U') IS NULL
    CREATE TABLE dbo.repo_auth_settings_history (
        id          BIGINT        NOT NULL IDENTITY(1,1) CONSTRAINT PK_repo_auth_settings_history PRIMARY KEY,
        owner       NVARCHAR(255) NOT NULL,
        repo        NVARCHAR(255) NOT NULL,
        changed_by  NVARCHAR(255) NOT NULL,
        changed_at  DATETIME2(0)  NOT NULL DEFAULT SYSUTCDATETIME(),
        section     NVARCHAR(40)  NOT NULL
            CONSTRAINT CK_repo_auth_settings_history_section CHECK (section IN (
                'auth_mode', 'anonymous_routes', 'roles', 'test_users',
                'posture_decision', 'posture_ack', 'detected_auth')),
        before_json NVARCHAR(MAX) NULL,
        after_json  NVARCHAR(MAX) NULL,
        loosening   BIT           NOT NULL DEFAULT 0
    );

-- latest_history(owner, repo) and the settings page's change list.
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_repo_auth_settings_history_repo'
               AND object_id = OBJECT_ID('dbo.repo_auth_settings_history'))
    CREATE INDEX IX_repo_auth_settings_history_repo ON dbo.repo_auth_settings_history (owner, repo, changed_at DESC);

IF OBJECT_ID('dbo.repo_access_matrix', 'U') IS NULL
    CREATE TABLE dbo.repo_access_matrix (
        owner        NVARCHAR(255) NOT NULL,
        repo         NVARCHAR(255) NOT NULL,
        matrix_json  NVARCHAR(MAX) NOT NULL,
        verified_sha NVARCHAR(64)  NULL,
        verified_at  DATETIME2(0)  NULL,
        CONSTRAINT PK_repo_access_matrix PRIMARY KEY (owner, repo)
    );
