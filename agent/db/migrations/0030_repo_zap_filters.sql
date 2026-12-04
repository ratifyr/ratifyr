-- aidw:pre-deploy
-- (Additive only -- a nullable column and a CHECK widened by one value -- so deploy.yml applies it before
-- the bicep revision swap while the old agent still serves: db_migrate --pre-deploy. The old agent never
-- reads the column and writes only the history sections it always did, and each still passes.)
--
-- ZAP alert filters (2026-10-24-zap-dast-design.md §6/§13): dbo.repo_auth_settings gains zap_filters, a
-- JSON list (NVARCHAR(MAX) + json.dumps, like roles) of a repo admin's false-positive filters
-- [{rule_id, path, reason, added_by, added_at}]. NULL = none saved. Repo-wide, read at scan time
-- (repo_auth_settings.get_zap_filters).
--
-- dbo.repo_auth_settings_history's section CHECK gains 'zap_filters' (one row per change, before/after
-- lists). Dropped and re-added under the same name, only while it doesn't already admit the new value.
--
-- Guarded so a re-run is a no-op. One batch (db_migrate runs each file as one).
IF COL_LENGTH('dbo.repo_auth_settings', 'zap_filters') IS NULL
    ALTER TABLE dbo.repo_auth_settings ADD zap_filters NVARCHAR(MAX) NULL;

IF EXISTS (SELECT 1 FROM sys.check_constraints
           WHERE name = 'CK_repo_auth_settings_history_section'
             AND parent_object_id = OBJECT_ID('dbo.repo_auth_settings_history')
             AND CHARINDEX('''zap_filters''', definition) = 0)
    ALTER TABLE dbo.repo_auth_settings_history DROP CONSTRAINT CK_repo_auth_settings_history_section;
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints
               WHERE name = 'CK_repo_auth_settings_history_section'
                 AND parent_object_id = OBJECT_ID('dbo.repo_auth_settings_history'))
    ALTER TABLE dbo.repo_auth_settings_history ADD CONSTRAINT CK_repo_auth_settings_history_section CHECK (section IN (
        'auth_mode', 'anonymous_routes', 'roles', 'test_users',
        'posture_decision', 'posture_ack', 'detected_auth', 'access_loosening', 'config', 'zap_filters'));
