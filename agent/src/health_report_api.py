"""On-demand "Generate Code Health Report" endpoints -- sibling to sessions_api.py, same
`_check_shared_secret` guard (called by a Next.js server route, never the browser directly).

Fire-and-forget background job, not a synchronous request: a Code Health scan runs for several
minutes (`agent/src/repo_scan.py`'s `"code_health"` profile, every static tool), far too long to
hold an HTTP request open. POST creates the job and returns its id immediately; GET is polled for
status/result. Appropriate because this app runs `minReplicas=maxReplicas=1` -- the same
in-process `asyncio.create_task` idiom `repo_scan.py`'s own background-refresh scans already use.
"""

from __future__ import annotations

import asyncio
import logging
import uuid

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import chat_model, health_report_store
from .health_report import job_view, run_health_report
from .sessions_api import _check_shared_secret

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/health-reports", tags=["health-reports"])


class HealthReportRequest(BaseModel):
    """Body of POST /health-reports: the repository and branch to scan, plus the caller's GitHub token and
    login for the clone."""
    owner: str
    repo: str
    branch: str
    github_token: str = ""
    user_login: str = ""


class HealthReportCreateResponse(BaseModel):
    """Answer to POST /health-reports: the id of the queued job to poll."""
    job_id: str


@router.post("", response_model=HealthReportCreateResponse, status_code=202)
async def create_health_report(body: HealthReportRequest, request: Request) -> HealthReportCreateResponse:
    """Queues a health-report job for the repository's branch and returns its id (202). 409 while another
    report for the same repository is still generating; requires the shared secret."""
    _check_shared_secret(request)

    # One report job in flight per (owner, repo) at a time -- adapted from sessions_api.py's
    # _reject_if_another_ticket_open. Deliberately NOT shared with the per-repo *session*
    # container cap (a report job gets its own independent sandbox slot) -- this guards against
    # a different problem: an unbounded number of tabs/clicks each provisioning a real
    # clone-and-bootstrap container for the same repo.
    if await health_report_store.has_active_job(body.owner, body.repo):
        raise HTTPException(
            status_code=409,
            detail=f"a health report is already generating for {body.owner}/{body.repo} -- wait for it to finish",
        )

    # The provider only picks which CLI the image's readiness probe checks for. No model credential
    # is resolved or passed: this job never drives an agent turn, and its container runs scanners
    # over an arbitrary branch on behalf of whoever clicked (spec 2026-10-08 5.1).
    chat_provider = await chat_model.get_provider()

    job_id = str(uuid.uuid4())
    await health_report_store.create_job(
        job_id, owner=body.owner, repo=body.repo, branch=body.branch, user_login=body.user_login,
    )
    asyncio.create_task(
        run_health_report(
            job_id,
            owner=body.owner,
            repo=body.repo,
            branch=body.branch,
            git_user_token=body.github_token,
            chat_provider=chat_provider,
        )
    )
    return HealthReportCreateResponse(job_id=job_id)


@router.get("/{job_id}")
async def get_health_report(job_id: str, request: Request) -> dict:
    """The job's current view (status, progress and, when done, the report); 404 for an unknown id.
    Requires the shared secret."""
    _check_shared_secret(request)
    job = await health_report_store.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="no such health report job")
    return job_view(job)
