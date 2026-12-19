-- Removes the Project entity (0004_create_projects.sql, 0005_add_project_default_branch.sql). A
-- session is identified by (owner, repo) alone now -- nothing reads dbo.projects or
-- dbo.sessions.project_id any more, and the "+ New Project" repo-scaffolding flow it backed is gone.
-- 0004 itself stays: it also adds dbo.sessions.awaiting_gate, which is still in use.
--
-- Ship this in a LATER release than the code that stopped reading project_id: once it runs, a
-- rollback to a build that still selects that column breaks every session read. The code without
-- project_id works against both schemas, so the order code-then-schema is always safe.
--
-- Guarded so a re-run (or a database that never had these objects) is a no-op. The FK was created
-- unnamed in 0004, so its system-generated name is looked up rather than hard-coded. One batch
-- (db_migrate runs each file as one), hence EXEC for the statements that would otherwise fail to
-- compile against a schema that no longer has the column.
DECLARE @fk sysname = (
    SELECT name FROM sys.foreign_keys
    WHERE parent_object_id = OBJECT_ID('dbo.sessions') AND referenced_object_id = OBJECT_ID('dbo.projects')
);
IF @fk IS NOT NULL
BEGIN
    DECLARE @drop_fk nvarchar(400) = N'ALTER TABLE dbo.sessions DROP CONSTRAINT ' + QUOTENAME(@fk);
    EXEC sp_executesql @drop_fk;
END;

IF EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_sessions_project' AND object_id = OBJECT_ID('dbo.sessions'))
    DROP INDEX IX_sessions_project ON dbo.sessions;

IF COL_LENGTH('dbo.sessions', 'project_id') IS NOT NULL
    EXEC('ALTER TABLE dbo.sessions DROP COLUMN project_id');

DROP TABLE IF EXISTS dbo.projects;
