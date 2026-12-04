-- aidw:pre-deploy
-- The Metrics Report (design spec 2026-10-08): agent/src/metrics_report_store.py and
-- agent/src/code_health_cache.py.
--
-- dbo.metrics_reports: the AUTHORITATIVE copy of each run's report model, one row per
-- (thread_id, run_id), upserted at finalize. report_json is canonical JSON (sorted keys, no
-- whitespace) and report_sha256 its hash; a row whose hash no longer matches is never served. The
-- Report tab renders only from here -- the repo copies (EXIT-REPORT.md, history/*) are display
-- copies an agent can edit. No FK to dbo.sessions: sessions_api.delete_session_full deletes these
-- rows itself.
--
-- dbo.code_health_cache: one Code Health section per (owner, repo, sha, toolchain digest, settings
-- digest), written by whichever scope computes it first and rendered by both -- that is what makes
-- the light and full Code Health byte-identical for one commit. Never updated. Its primary key is
-- NONCLUSTERED: the five key columns can exceed a clustered key's 900-byte limit (1,700 for
-- nonclustered), and a clustered key would warn at create time and fail on an oversized insert.
--
-- One batch (db_migrate runs each file as one); guarded so a re-run is a no-op. Phase 1 of the auth
-- plan, which also planned 0024, landed second as 0025.
IF OBJECT_ID('dbo.metrics_reports', 'U') IS NULL
CREATE TABLE dbo.metrics_reports (
    thread_id     NVARCHAR(64)  NOT NULL,
    run_id        NVARCHAR(64)  NOT NULL,
    owner         NVARCHAR(255) NOT NULL,
    repo          NVARCHAR(255) NOT NULL,
    sha           NVARCHAR(64)  NOT NULL,
    report_json   NVARCHAR(MAX) NOT NULL,
    report_sha256 CHAR(64)      NOT NULL,
    created_at    DATETIME2(0)  NOT NULL CONSTRAINT DF_metrics_reports_created_at DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_metrics_reports PRIMARY KEY (thread_id, run_id)
);

IF OBJECT_ID('dbo.code_health_cache', 'U') IS NULL
CREATE TABLE dbo.code_health_cache (
    owner            NVARCHAR(255) NOT NULL,
    repo             NVARCHAR(255) NOT NULL,
    sha              NVARCHAR(64)  NOT NULL,
    toolchain_digest NVARCHAR(64)  NOT NULL,
    settings_digest  NVARCHAR(64)  NOT NULL,
    section_json     NVARCHAR(MAX) NOT NULL,
    created_at       DATETIME2(0)  NOT NULL CONSTRAINT DF_code_health_cache_created_at DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_code_health_cache PRIMARY KEY NONCLUSTERED (owner, repo, sha, toolchain_digest, settings_digest)
);
