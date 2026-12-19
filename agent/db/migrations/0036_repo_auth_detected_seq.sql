-- aidw:pre-deploy
-- The stored detection's write generation as its own column (step 1, PostgreSQL; spec E9):
-- dbo.repo_auth_settings.detected_auth_seq holds detected_auth's `seq`, so set_detected_auth's
-- compare-and-swap and set_posture_decision compare a plain column (COALESCE(detected_auth_seq, -1))
-- instead of reading the JSON in SQL. Every writer of detected_auth also writes it. NULL = no detection,
-- text that isn't JSON, or a record without an integer seq: all compare as -1, "nothing stored", as
-- before.
--
-- Additive only (a nullable column and its backfill), so it runs before the new agent starts. The
-- backfill reads the column added in the same batch (db_migrate runs each file as one), hence EXEC.
-- Guarded, and the backfill is idempotent, so a re-run is a no-op.
IF COL_LENGTH('dbo.repo_auth_settings', 'detected_auth_seq') IS NULL
    ALTER TABLE dbo.repo_auth_settings ADD detected_auth_seq INT NULL;

EXEC(N'UPDATE dbo.repo_auth_settings SET detected_auth_seq = TRY_CAST(JSON_VALUE(detected_auth, ''$.seq'') AS INT)
        WHERE ISJSON(detected_auth) = 1;');
