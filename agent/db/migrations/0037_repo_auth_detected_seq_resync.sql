-- Re-runs 0036's backfill of dbo.repo_auth_settings.detected_auth_seq once the new agent is live, so this
-- file has no pre-deploy marker: it applies after the swap (the post-deploy step, or a migrate with no agent
-- holding the running lock).
--
-- 0036 runs before the swap, while the old agent still serves. The old agent's detection writes change
-- detected_auth but never detected_auth_seq, so a repo whose detection changed in that window keeps a stale
-- seq. Its every later compare-and-swap (set_detected_auth, set_posture_decision) would lose, and nothing
-- else writes the column back.
--
-- Safe beside the new agent, which writes both columns together: a concurrent write and this UPDATE are
-- ordered by their row locks, and both leave the column equal to the JSON's seq. Idempotent.
-- A rollback to an agent from before 0036 reopens the gap: run this statement again after rolling forward.
EXEC(N'UPDATE dbo.repo_auth_settings SET detected_auth_seq = TRY_CAST(JSON_VALUE(detected_auth, ''$.seq'') AS INT)
        WHERE ISJSON(detected_auth) = 1;');
