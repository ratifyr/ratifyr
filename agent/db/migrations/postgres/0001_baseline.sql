-- aidw:pre-deploy
-- The PostgreSQL baseline: the end state of SQL Server migrations 0001-0037 (agent/db/migrations/mssql/ to 20514a3),
-- translated. Objects those migrations dropped (projects, repo_vaults, repo_access_matrix, sessions.project_id,
-- org_settings.credential_kind) are absent. Run as the owner role (db_migrate, from db_bootstrap), which owns
-- every table; db_bootstrap's default privileges give the agent's role row access to each.
--
-- Translation: NVARCHAR -> text, VARCHAR(n)/CHAR(n) kept, DATETIME2(0) -> timestamp(0) without time zone
-- holding naive UTC (E8), BIT -> boolean, UNIQUEIDENTIFIER -> uuid, VARBINARY -> bytea,
-- IDENTITY(1,1) -> GENERATED ALWAYS AS IDENTITY. SQL Server's default collation compares text without case;
-- here citext does that where names are looked up (E1): owner, repo, env_name, setting_key and every login
-- column (user_login, *_by), keys included. Branch names, shas, digests, thread and run ids, and secret
-- scopes and names stay text: written and read back in one spelling.

CREATE TABLE IF NOT EXISTS dbo.sessions (
    session_id       uuid         NOT NULL PRIMARY KEY,
    owner            citext       NOT NULL,
    repo             citext       NOT NULL,
    user_login       citext       NOT NULL,
    title            text         NOT NULL,
    source_branch    text         NOT NULL,
    work_branch      text         NOT NULL,
    run_id           varchar(8)   NULL,
    current_stage    text         NULL,
    status           varchar(20)  NOT NULL
                       CONSTRAINT CK_sessions_status
                       CHECK (status IN ('in_progress','completed','failed','rejected')),
    started_at       timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    ended_at         timestamp(0) NULL,
    merge_ready      boolean      NULL,
    pr_title         text         NULL,
    pr_url           text         NULL,
    failure_stage    text         NULL,
    failure_type     text         NULL,
    failure_message  text         NULL,
    updated_at       timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    awaiting_gate    boolean      NULL,
    provider         text         NULL
                       CONSTRAINT CK_sessions_provider
                       CHECK (provider IN ('copilot','claude')),
    code_gen_mode    text         NULL
                       CONSTRAINT CK_sessions_code_gen_mode
                       CHECK (code_gen_mode IN ('yolo','draft_verify','mission_critical'))
);
CREATE INDEX IF NOT EXISTS IX_sessions_repo_recent ON dbo.sessions (owner, repo, source_branch, started_at DESC);

CREATE TABLE IF NOT EXISTS dbo.org_settings (
    id                          int          NOT NULL PRIMARY KEY
                                  CONSTRAINT CK_org_settings_singleton
                                  CHECK (id = 1),
    provider                    text         NOT NULL
                                  CONSTRAINT CK_org_settings_provider
                                  CHECK (provider IN ('copilot','claude')),
    credential_secret_name      text         NULL,
    updated_at                  timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    updated_by                  citext       NULL,
    last_validation_ok          boolean      NULL,
    last_validated_at           timestamp(0) NULL,
    support_repo                text         NULL,
    design_md                   text         NULL,
    gitleaks_extra_stopwords    text         NULL,
    gitleaks_extra_allow_paths  text         NULL
);

CREATE TABLE IF NOT EXISTS dbo.run_events (
    seq          bigint       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id       varchar(8)   NOT NULL,
    session_id   uuid         NOT NULL REFERENCES dbo.sessions (session_id),
    ts           timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    stage        text         NULL,
    node         text         NULL,
    type         varchar(20)  NOT NULL
                   CONSTRAINT CK_run_events_type
                   CHECK (type IN ('node_started','node_finished','tool_call','reasoning','gate_paused','gate_resolved')),
    summary      text         NULL,
    payload      text         NULL,
    token_usage  text         NULL,
    input_text   bytea        NULL,
    output_text  bytea        NULL,
    input_size   int          NULL,
    output_size  int          NULL
);
CREATE INDEX IF NOT EXISTS IX_run_events_run ON dbo.run_events (run_id, seq);
CREATE INDEX IF NOT EXISTS IX_run_events_session ON dbo.run_events (session_id, seq);

CREATE TABLE IF NOT EXISTS dbo.repo_auth_settings (
    owner              citext       NOT NULL,
    repo               citext       NOT NULL,
    auth_mode          text         NOT NULL DEFAULT 'required'
        CONSTRAINT CK_repo_auth_settings_mode CHECK (auth_mode IN ('required', 'anonymous_list', 'none')),
    anonymous_routes   text         NULL,
    updated_by         citext       NULL,
    updated_at         timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    roles              text         NULL,
    detected_auth      text         NULL,
    posture_decision   text         NULL,
    posture_ack        text         NULL,
    zap_filters        text         NULL,
    detected_auth_seq  int          NULL,
    CONSTRAINT PK_repo_auth_settings PRIMARY KEY (owner, repo)
);

CREATE TABLE IF NOT EXISTS dbo.repo_test_users (
    owner       citext       NOT NULL,
    repo        citext       NOT NULL,
    users       text         NULL,
    updated_by  citext       NULL,
    updated_at  timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT PK_repo_test_users PRIMARY KEY (owner, repo)
);

CREATE TABLE IF NOT EXISTS dbo.repo_test_config (
    owner       citext       NOT NULL,
    repo        citext       NOT NULL,
    entries     text         NULL,
    updated_by  citext       NULL,
    updated_at  timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT PK_repo_test_config PRIMARY KEY (owner, repo)
);

CREATE TABLE IF NOT EXISTS dbo.repo_design_settings (
    owner       citext       NOT NULL,
    repo        citext       NOT NULL,
    design_md   text         NULL,
    updated_by  citext       NULL,
    updated_at  timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT PK_repo_design_settings PRIMARY KEY (owner, repo)
);

CREATE TABLE IF NOT EXISTS dbo.health_reports (
    job_id        uuid         NOT NULL PRIMARY KEY,
    owner         citext       NOT NULL,
    repo          citext       NOT NULL,
    branch        text         NOT NULL,
    user_login    citext       NOT NULL,
    status        varchar(20)  NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    report_json   text         NULL,
    error_message text         NULL,
    created_at    timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    completed_at  timestamp(0) NULL
);
CREATE INDEX IF NOT EXISTS IX_health_reports_owner_repo_status ON dbo.health_reports (owner, repo, status);

CREATE TABLE IF NOT EXISTS dbo.runtime_settings (
    setting_key   citext       NOT NULL PRIMARY KEY,
    setting_value text         NULL,
    updated_at    timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    updated_by    citext       NULL
);

CREATE TABLE IF NOT EXISTS dbo.verify_check_results (
    id            bigint       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id    uuid         NOT NULL REFERENCES dbo.sessions (session_id),
    run_id        varchar(8)   NOT NULL,
    stage         text         NOT NULL,
    attempt       int          NOT NULL,
    timing        varchar(20)  NOT NULL
                    CONSTRAINT CK_verify_check_results_timing
                    CHECK (timing IN ('before_review','after_submit')),
    code_gen_mode varchar(20)  NOT NULL
                    CONSTRAINT CK_verify_check_results_mode
                    CHECK (code_gen_mode IN ('yolo','draft_verify','mission_critical')),
    policy        varchar(10)  NOT NULL
                    CONSTRAINT CK_verify_check_results_policy
                    CHECK (policy IN ('off','advisory','blocking')),
    check_id      text         NOT NULL,
    status        varchar(10)  NOT NULL
                    CONSTRAINT CK_verify_check_results_status
                    CHECK (status IN ('passed','failed','infra','skipped','advisory')),
    detail        text         NULL,
    source        text         NULL,
    stage_passed  boolean      NOT NULL,
    uncatalogued  boolean      NOT NULL DEFAULT false,
    created_at    timestamp(0) NOT NULL DEFAULT timezone('utc', now())
);
CREATE INDEX IF NOT EXISTS IX_verify_check_results_session ON dbo.verify_check_results (session_id, stage, attempt);
CREATE INDEX IF NOT EXISTS IX_verify_check_results_check ON dbo.verify_check_results (check_id, status, created_at);

CREATE TABLE IF NOT EXISTS dbo.metrics_reports (
    thread_id     text         NOT NULL,
    run_id        text         NOT NULL,
    owner         citext       NOT NULL,
    repo          citext       NOT NULL,
    sha           text         NOT NULL,
    report_json   text         NOT NULL,
    report_sha256 char(64)     NOT NULL,
    created_at    timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT PK_metrics_reports PRIMARY KEY (thread_id, run_id)
);

CREATE TABLE IF NOT EXISTS dbo.code_health_cache (
    owner            citext       NOT NULL,
    repo             citext       NOT NULL,
    sha              text         NOT NULL,
    toolchain_digest text         NOT NULL,
    settings_digest  text         NOT NULL,
    section_json     text         NOT NULL,
    created_at       timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT PK_code_health_cache PRIMARY KEY (owner, repo, sha, toolchain_digest, settings_digest)
);

CREATE TABLE IF NOT EXISTS dbo.repo_auth_settings_history (
    id          bigint       GENERATED ALWAYS AS IDENTITY CONSTRAINT PK_repo_auth_settings_history PRIMARY KEY,
    owner       citext       NOT NULL,
    repo        citext       NOT NULL,
    changed_by  citext       NOT NULL,
    changed_at  timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    section     text         NOT NULL
        CONSTRAINT CK_repo_auth_settings_history_section CHECK (section IN (
            'auth_mode', 'anonymous_routes', 'roles', 'test_users',
            'posture_decision', 'posture_ack', 'detected_auth', 'access_loosening', 'config', 'zap_filters')),
    before_json text         NULL,
    after_json  text         NULL,
    loosening   boolean      NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS IX_repo_auth_settings_history_repo ON dbo.repo_auth_settings_history (owner, repo, changed_at DESC);

CREATE TABLE IF NOT EXISTS dbo.repo_access_matrices (
    id            bigint       GENERATED ALWAYS AS IDENTITY CONSTRAINT PK_repo_access_matrices PRIMARY KEY,
    owner         citext       NOT NULL,
    repo          citext       NOT NULL,
    verified_sha  text         NOT NULL,
    source_branch text         NOT NULL,
    work_branch   text         NOT NULL,
    run_id        text         NOT NULL,
    verified_at   timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    matrix_json   text         NOT NULL
);
CREATE INDEX IF NOT EXISTS IX_repo_access_matrices_repo ON dbo.repo_access_matrices (owner, repo, verified_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS dbo.repo_config_secrets (
    owner      citext       NOT NULL,
    repo       citext       NOT NULL,
    env_name   citext       NOT NULL,
    ciphertext bytea        NOT NULL,
    key_id     char(16)     NOT NULL,
    set_by     citext       NOT NULL,
    set_at     timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT PK_repo_config_secrets PRIMARY KEY (owner, repo, env_name)
);

CREATE TABLE IF NOT EXISTS dbo.repo_scan_policy (
    owner       citext       NOT NULL,
    repo        citext       NOT NULL,
    policy      text         NULL,
    updated_by  citext       NULL,
    updated_at  timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT PK_repo_scan_policy PRIMARY KEY (owner, repo)
);

CREATE TABLE IF NOT EXISTS dbo.platform_secrets (
    scope       text         NOT NULL,
    name        text         NOT NULL,
    ciphertext  bytea        NOT NULL,
    key_id      text         NOT NULL,
    set_by      citext       NULL,
    set_at      timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT PK_platform_secrets PRIMARY KEY (scope, name)
);

CREATE TABLE IF NOT EXISTS dbo.provenance_keys (
    kid         text         NOT NULL CONSTRAINT PK_provenance_keys PRIMARY KEY,
    mac_key     bytea        NOT NULL,
    created_at  timestamp(0) NOT NULL DEFAULT timezone('utc', now())
);

CREATE TABLE IF NOT EXISTS dbo.seat_usage (
    month         char(7)      NOT NULL,
    user_id       text         NOT NULL,
    first_seen_at timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    last_seen_at  timestamp(0) NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT PK_seat_usage PRIMARY KEY (month, user_id)
);
