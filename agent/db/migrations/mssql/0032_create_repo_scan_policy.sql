-- aidw:pre-deploy
-- Per-repo scan policy (agent/src/repo_scan_policy.py): a repository admin's declared list of rule
-- scopes the Code Health scan does not count -- rule classes that misfire on the repository's nature
-- (a tooling repository's subprocess use, a scripts directory's file I/O), never secrets or critical
-- findings (the module refuses those). Keyed on (owner, repo) like repo_design_settings (0016).
-- policy is the validated JSON document {"version": 1, "scopes": [...]} stored verbatim; NULL/absent
-- = no policy. Read at scan time (repo_scan.run_repo_scan, code_health.compute_code_health) and
-- DISCLOSED on every report (the section's "scoped" rows, the summary's "scan_policy" rows), so the
-- health score stays honest about what it did not count. The platform ignores repo-level tool
-- configs on purpose (gate fidelity); this table is the one declared, visible way to scope a rule.
CREATE TABLE dbo.repo_scan_policy (
    owner       NVARCHAR(255) NOT NULL,
    repo        NVARCHAR(255) NOT NULL,
    policy      NVARCHAR(MAX) NULL,
    updated_by  NVARCHAR(255) NULL,                 -- audit only
    updated_at  DATETIME2(0)  NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_repo_scan_policy PRIMARY KEY (owner, repo)
);
