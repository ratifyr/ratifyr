-- Auth Phase 2 (plan ruling P7): drops dbo.repo_access_matrix, the one-row-per-repo matrix table
-- Phase 1's 0025 created and no code ever wrote or read. Phase 2's verified matrix is the append-only
-- dbo.repo_access_matrices (0026).
--
-- Destructive, so NOT marked -- aidw:pre-deploy: deploy.yml's post-deploy step applies it once the
-- new agent is live (0023's rule; db_migrate's pre-deploy run stops here).
IF OBJECT_ID('dbo.repo_access_matrix', 'U') IS NOT NULL
    DROP TABLE dbo.repo_access_matrix;
