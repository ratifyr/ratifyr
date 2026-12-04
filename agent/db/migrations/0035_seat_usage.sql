-- aidw:pre-deploy
-- Seat usage (public-release design D6, the terms' per-seat licensing; agent/src/seats.py): one row
-- per GitHub user per UTC month in which they provisioned or resumed a session (a headless run counts
-- its token's user). Org Settings shows "N of M seats used this month" from it; the admin-only export
-- gives each month's count for the annual certification of the highest month. Over the licensed seats
-- is a warning and a report stamp, never a block.
--
-- user_id is the GitHub user id (immutable), never a login or email. It stays in this table: the
-- provenance record carries only the month's counts.
--
-- Additive only (one new table), so deploy.yml applies it before the revision swap.
IF OBJECT_ID('dbo.seat_usage', 'U') IS NULL
CREATE TABLE dbo.seat_usage (
    month         CHAR(7)       NOT NULL,
    user_id       NVARCHAR(32)  NOT NULL,
    first_seen_at DATETIME2(0)  NOT NULL DEFAULT SYSUTCDATETIME(),
    last_seen_at  DATETIME2(0)  NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_seat_usage PRIMARY KEY (month, user_id)
);
