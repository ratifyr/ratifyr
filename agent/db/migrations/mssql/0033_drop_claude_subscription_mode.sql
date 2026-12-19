-- Removes the Claude subscription-token mode (0007's credential_kind): a product may not
-- intermediate Claude.ai subscription credentials (Anthropic's terms; public-release design
-- section N), so only API-key credentials remain.
--
-- 1. An org credential saved as a subscription token is cleared, never reused as if it were an API
--    key: the provider choice stays, credential_secret_name goes NULL, and the Settings page asks
--    the admin for an API key (session_ready is false until one is saved).
-- 2. The column and its CHECK are dropped.
--
-- Destructive, so NOT marked -- aidw:pre-deploy: deploy.yml's post-deploy step applies it once the
-- new agent (which no longer reads credential_kind) is live (0023's rule). Dynamic SQL keeps the
-- batch compilable on a re-run after the column is gone.
IF COL_LENGTH('dbo.org_settings', 'credential_kind') IS NOT NULL
BEGIN
    EXEC(N'UPDATE dbo.org_settings
             SET credential_secret_name = NULL, last_validation_ok = NULL, last_validated_at = NULL
           WHERE credential_kind = ''oauth'';');
    IF OBJECT_ID('dbo.CK_org_settings_credential_kind', 'C') IS NOT NULL
        EXEC(N'ALTER TABLE dbo.org_settings DROP CONSTRAINT CK_org_settings_credential_kind;');
    EXEC(N'ALTER TABLE dbo.org_settings DROP COLUMN credential_kind;');
END
