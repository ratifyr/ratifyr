-- aidw:pre-deploy
-- (Additive only -- a new table, its index, and a CHECK widened by one value -- so deploy.yml applies
-- it before the bicep revision swap while the old agent still serves: db_migrate --pre-deploy,
-- R63/R111. The old agent writes only the history sections it always did, and each still passes.)
--
-- Auth Phase 2 (design spec 2026-10-04 §6, SPEC-10/SPEC-19; plan rulings P7, P10, A2, A36):
--
-- dbo.repo_access_matrices is the verified route-access matrix, APPEND-ONLY: one row per run whose
-- verdict was merge-ready outside YOLO under posture enforce or preserve (exit_nodes'
-- exit_finalize_node, through access_matrix.append_row); no code path updates or deletes it.
-- A row is ONE ticket's delta plus a snapshot. matrix_json = {"version": 1,
--   "base_row_ids": [every row folded into the prior this ticket planned against: the merged rows
--     plus its work branch's own unmerged rows],
--   "changed_keys"/"retired_keys": [[origin, METHOD, route], ...] (this ticket's changes only),
--   "acked_keys": [...] (the loosenings an admin approved at this ticket's Plan gate),
--   "rules": [AccessRule + {"level": approved|anon_probed|role_probed}] (the full snapshot)}.
-- A later plan's loosening check compares with the fold of every row among the repo's newest 20 that
-- GitHub says is merged into the source branch (access_matrix.baseline), so an unmerged run never
-- moves the baseline; that plan's prior also folds its own work branch's unmerged rows. It replaces
-- Phase 1's never-written one-row-per-repo dbo.repo_access_matrix, which 0027 drops after the swap.
--
-- dbo.repo_auth_settings_history's section CHECK gains 'access_loosening': a repo admin's
-- acknowledgment, at the Plan gate, of a plan that loosens access. Dropped and re-added under the
-- same name, and only while it doesn't already admit the new value.
--
-- Guarded so a re-run is a no-op. One batch (db_migrate runs each file as one).
IF OBJECT_ID('dbo.repo_access_matrices', 'U') IS NULL
    CREATE TABLE dbo.repo_access_matrices (
        id            BIGINT        NOT NULL IDENTITY(1,1) CONSTRAINT PK_repo_access_matrices PRIMARY KEY,
        owner         NVARCHAR(255) NOT NULL,
        repo          NVARCHAR(255) NOT NULL,
        verified_sha  NVARCHAR(64)  NOT NULL,
        source_branch NVARCHAR(255) NOT NULL,
        work_branch   NVARCHAR(255) NOT NULL,
        run_id        NVARCHAR(64)  NOT NULL,
        verified_at   DATETIME2(0)  NOT NULL DEFAULT SYSUTCDATETIME(),
        matrix_json   NVARCHAR(MAX) NOT NULL
    );

-- access_matrix.recent_rows: the repo's newest rows first.
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_repo_access_matrices_repo'
               AND object_id = OBJECT_ID('dbo.repo_access_matrices'))
    CREATE INDEX IX_repo_access_matrices_repo ON dbo.repo_access_matrices (owner, repo, verified_at DESC, id DESC);

IF EXISTS (SELECT 1 FROM sys.check_constraints
           WHERE name = 'CK_repo_auth_settings_history_section'
             AND parent_object_id = OBJECT_ID('dbo.repo_auth_settings_history')
             AND CHARINDEX('access_loosening', definition) = 0)
    ALTER TABLE dbo.repo_auth_settings_history DROP CONSTRAINT CK_repo_auth_settings_history_section;
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints
               WHERE name = 'CK_repo_auth_settings_history_section'
                 AND parent_object_id = OBJECT_ID('dbo.repo_auth_settings_history'))
    ALTER TABLE dbo.repo_auth_settings_history ADD CONSTRAINT CK_repo_auth_settings_history_section CHECK (section IN (
        'auth_mode', 'anonymous_routes', 'roles', 'test_users',
        'posture_decision', 'posture_ack', 'detected_auth', 'access_loosening'));
