-- aidw:pre-deploy
-- The GitHub user id of the person who started each session (user_login is renameable; ids never
-- change). A Claude session runs on that person's own subscription token when they saved one under
-- My settings (agent/src/chat_model.py get_runtime_auth_token), whoever opens the session
-- later. Rows from before this column, and headless runs, stay NULL and use the organization's
-- credential.
--
-- Additive only (one nullable column), so deploy.yml applies it before the revision swap.
IF COL_LENGTH('dbo.sessions', 'github_id') IS NULL
ALTER TABLE dbo.sessions ADD github_id NVARCHAR(32) NULL;
