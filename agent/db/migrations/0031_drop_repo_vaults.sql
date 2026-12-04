-- Repo config values (2026-10-21-repo-config-values-design.md): drops dbo.repo_vaults, the per-user
-- Key Vault pointer + secret selection (0002, 0009). The app-side Key Vault picker, OBO fetch and
-- in-memory secret cache are gone; values now live in the repo config list (dbo.repo_test_config)
-- and encrypted secrets (dbo.repo_config_secrets, 0028).
--
-- Destructive, so NOT marked -- aidw:pre-deploy: deploy.yml's post-deploy step applies it once the
-- new agent is live (0023's rule; db_migrate's pre-deploy run stops here).
IF OBJECT_ID('dbo.repo_vaults', 'U') IS NOT NULL
    DROP TABLE dbo.repo_vaults;
