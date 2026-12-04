"""Seat usage (public-release design D6; dbo.seat_usage, migration 0035).

A seat is a GitHub user who provisioned or resumed a session in a UTC calendar month; a headless run
counts its token's user. Over the licensed seats is a warning (Org Settings) and a report stamp,
never a block. The user id stays in this table: the provenance record carries only the counts, and
the admin's export carries only each month's count (the annual certification is of the highest).

Self-check: `cd agent && uv run python -m src.seats`.
"""

from __future__ import annotations

import csv
import io
import json
import logging
from datetime import datetime, timezone
from typing import Any

import httpx

from . import config, license, session_store

logger = logging.getLogger(__name__)

_GITHUB_USER_URL = "https://api.github.com/user"


def current_month() -> str:
    """The current UTC month as YYYY-MM, the key seat use is counted under."""
    return datetime.now(timezone.utc).strftime("%Y-%m")


async def record_use(user_id: str) -> None:
    """Counts `user_id` (a GitHub user id) for this month. Best-effort: a seat count must never
    stop a session, so a failure is logged and dropped."""
    if not str(user_id or "").strip():
        return
    try:
        pool = await session_store._get_pool()  # noqa: SLF001 -- same package; one shared aioodbc pool
        async with pool.acquire() as conn, conn.cursor() as cur:
            await cur.execute(
                """
                MERGE dbo.seat_usage WITH (HOLDLOCK) AS target
                USING (SELECT ? AS month, ? AS user_id) AS src ON target.month = src.month AND target.user_id = src.user_id
                WHEN MATCHED THEN UPDATE SET last_seen_at = SYSUTCDATETIME()
                WHEN NOT MATCHED THEN INSERT (month, user_id) VALUES (src.month, src.user_id);
                """,
                current_month(), str(user_id).strip(),
            )
    except Exception:  # noqa: BLE001 -- see docstring
        logger.warning("could not record seat use", exc_info=True)


async def record_token_user(github_token: str) -> None:
    """A headless run's seat: the GitHub user its token belongs to (GET /user). Best-effort."""
    if not github_token:
        return
    try:
        async with httpx.AsyncClient(timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS) as client:
            resp = await client.get(_GITHUB_USER_URL, headers={
                "Authorization": f"Bearer {github_token}", "Accept": "application/vnd.github+json",
            })
        resp.raise_for_status()
        await record_use(str(resp.json().get("id") or ""))
    except Exception:  # noqa: BLE001
        logger.warning("could not identify the headless run's GitHub user for the seat count", exc_info=True)


async def monthly_counts() -> list[dict[str, Any]]:
    """[{month, seats_used}], oldest month first."""
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute("SELECT month, COUNT(*) FROM dbo.seat_usage GROUP BY month ORDER BY month")
        rows = await cur.fetchall()
    return [{"month": str(row[0]), "seats_used": int(row[1])} for row in rows]


async def used_this_month() -> int:
    """How many distinct users have started or resumed a session this month; 0 when none are recorded."""
    month = current_month()
    return next((row["seats_used"] for row in await monthly_counts() if row["month"] == month), 0)


def over_seats(status: dict[str, Any], used: int) -> bool:
    """Whether the license is a licensed one with a seat count and this month's use exceeds it."""
    return status["mode"] == "licensed" and status["seats"] is not None and used > status["seats"]


def seat_line(status: dict[str, Any], used: int) -> str:
    """The seat row's text: "N of M seats used this month" under a license, else the count of users this
    month with the free-use or evaluation-mode note."""
    if status["mode"] == "licensed" and status["seats"] is not None:
        return f"{used} of {status['seats']} seats used this month"
    note = "free use: no seat limit" if status["mode"] == "free" else "evaluation mode: no licensed seats"
    return f"{used} {'user' if used == 1 else 'users'} this month ({note})"


def license_view(status: dict[str, Any], used: int | None) -> dict[str, Any]:
    """Org Settings' "License and seats" section, ready to paint: rows of {label, value, tone}, an
    optional notice {tone, text}, and the export formats. Tones: "neutral" | "warning"."""
    active = status["mode"] != "evaluation"  # licensed, or a declared free use
    rows = [{"label": "License", "value": status["footer"] or status["banner"],
             "tone": "neutral" if active else "warning"}]
    if status["reason"] and status["reason"] != "no license is configured":
        rows.append({"label": "Why", "value": f"Not applied: {status['reason']}.", "tone": "warning"})
    notice = None
    if used is None:
        rows.append({"label": "Seats", "value": "The seat count could not be read.", "tone": "warning"})
    else:
        over = over_seats(status, used)
        rows.append({"label": "Seats", "value": seat_line(status, used), "tone": "warning" if over else "neutral"})
        if over:
            notice = {"tone": "warning", "text": (
                f"{seat_line(status, used)}: more than your license covers. Nothing is blocked; buy the extra "
                "seats for this period, and certify the highest month at your annual seat certification."
            )}
    return {
        "title": "License and seats",
        "rows": rows,
        "notice": notice,
        "export": {"label": "Download seat history (each month's count, for the annual certification)",
                   "formats": [{"format": "csv", "label": "CSV"}, {"format": "json", "label": "JSON"}]},
    }


def export(months: list[dict[str, Any]], status: dict[str, Any], fmt: str) -> tuple[str, str]:
    """(media type, body) of the seat history: each month's count and which month was highest. No
    user ids. Raises ValueError for a format other than csv/json."""
    highest = max(months, key=lambda m: (m["seats_used"], m["month"]), default=None)
    if fmt == "json":
        return "application/json", json.dumps({
            "license_id": status["license_id"], "seats_licensed": status["seats"],
            "months": months, "highest_month": highest,
        }, indent=2) + "\n"
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(["month", "seats_used", "highest"])
        for m in months:
            writer.writerow([m["month"], m["seats_used"], "yes" if m is highest else ""])
        return "text/csv", out.getvalue()
    raise ValueError(f"format must be csv or json, not {fmt!r}")


async def current_view() -> dict[str, Any]:
    """license_view for this deployment, now."""
    status = license.current_status()
    try:
        used: int | None = await used_this_month()
    except Exception:  # noqa: BLE001 -- the page still shows the license
        logger.warning("could not read the seat count", exc_info=True)
        used = None
    return license_view(status, used)


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.seats`. Covers the seat line, the over-seat test, the
    license view and record_use's MERGE, including that it skips an empty id and survives a database
    failure."""
    import asyncio
    from unittest.mock import AsyncMock, patch

    evaluation = license.status("")
    acme = {"mode": "licensed", "license_id": "lic-1", "licensee": "Acme Corp", "seats": 10, "banner": None,
            "footer": "Licensed to Acme Corp", "reason": None}

    # Within the seats: neutral rows, no notice; the licensee line comes from the server.
    view = license_view(acme, 7)
    assert [r["value"] for r in view["rows"]] == ["Licensed to Acme Corp", "7 of 10 seats used this month"], view
    assert all(r["tone"] == "neutral" for r in view["rows"]) and view["notice"] is None
    # Over-seat month: a warning tone and notice, never a block (nothing here can refuse anything).
    over = license_view(acme, 12)
    assert over["rows"][1] == {"label": "Seats", "value": "12 of 10 seats used this month", "tone": "warning"}
    assert over["notice"]["tone"] == "warning" and "Nothing is blocked" in over["notice"]["text"]
    assert over_seats(acme, 12) and not over_seats(acme, 10) and not over_seats(evaluation, 999)
    # Evaluation: the banner text, the count without a denominator; a refused token says why.
    ev = license_view(evaluation, 1)
    assert ev["rows"][0]["value"] == license.EVALUATION_BANNER and ev["rows"][0]["tone"] == "warning"
    assert ev["rows"][1]["value"] == "1 user this month (evaluation mode: no licensed seats)"
    assert "could not be verified" in license_view(license.status("junk"), 0)["rows"][1]["value"]
    assert license_view(acme, None)["rows"][1]["tone"] == "warning"
    # Declared free use: neutral, no seat limit; a bad token next to it still says why.
    free = license_view(license.status("", free_use="non-profit"), 3)
    assert free["rows"][0]["tone"] == "neutral" and free["rows"][0]["value"].startswith("Free use declared:"), free
    assert free["rows"][1]["value"] == "3 users this month (free use: no seat limit)" and free["notice"] is None
    assert "could not be verified" in license_view(license.status("junk", free_use="personal"), 0)["rows"][1]["value"]
    assert "not one of" in license_view(license.status("", free_use="startup"), 0)["rows"][1]["value"]

    # Export: each month's count and the highest; no user ids anywhere.
    months = [{"month": "2026-09", "seats_used": 4}, {"month": "2026-10", "seats_used": 9}, {"month": "2026-11", "seats_used": 6}]
    media, body = export(months, acme, "csv")
    assert media == "text/csv" and body.splitlines() == ["month,seats_used,highest", "2026-09,4,", "2026-10,9,yes", "2026-11,6,"], body
    media, body = export(months, acme, "json")
    parsed = json.loads(body)
    assert parsed["highest_month"] == {"month": "2026-10", "seats_used": 9} and parsed["seats_licensed"] == 10
    assert export([], evaluation, "json")[1].count("null") == 3
    try:
        export(months, acme, "xml")
    except ValueError:
        pass
    else:
        raise AssertionError("an unknown format must raise")

    # record_use: one MERGE per (month, user), a blank id is not a seat, a DB failure never raises.
    seen: list[tuple[str, tuple[Any, ...]]] = []

    class _Cur:
        """Database cursor stand-in that records each executed statement and its parameters."""
        async def __aenter__(self) -> _Cur:
            """Enters the cursor's async context."""
            return self

        async def __aexit__(self, *exc: object) -> None:
            """Leaves the cursor's async context without suppressing errors."""
            return None

        async def execute(self, sql: str, *a: Any) -> None:
            """Records the statement, whitespace-collapsed, and its parameters."""
            seen.append((" ".join(sql.split()), a))

    class _Db:
        """Connection-pool stand-in whose acquired connection hands out the recording cursor."""
        def acquire(self) -> _Db:
            """The pool's connection: this same object."""
            return self

        async def __aenter__(self) -> _Db:
            """Enters the connection's async context."""
            return self

        async def __aexit__(self, *exc: object) -> None:
            """Leaves the connection's async context without suppressing errors."""
            return None

        def cursor(self) -> _Cur:
            """A fresh recording cursor."""
            return _Cur()

    with patch.object(session_store, "_get_pool", AsyncMock(return_value=_Db())):
        asyncio.run(record_use("4242"))
        asyncio.run(record_use(""))
    assert len(seen) == 1 and seen[0][0].startswith("MERGE dbo.seat_usage WITH (HOLDLOCK)") and seen[0][1] == (current_month(), "4242")
    with patch.object(session_store, "_get_pool", AsyncMock(side_effect=RuntimeError("db down"))):
        asyncio.run(record_use("4242"))  # logged, never raised
    print("seats self-check: ok")


if __name__ == "__main__":
    _demo()
