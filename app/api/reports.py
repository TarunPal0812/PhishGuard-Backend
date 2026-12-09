import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

from arq import create_pool
from arq.connections import RedisSettings
from fastapi import APIRouter, HTTPException, Request, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.config import get_settings
from app.deps import AdminUser, CurrentUser, Session
from app.limiter import limiter
from app.models import ActionRequest, ActionStatus, AuditLog, Report, Role, User
from app.schemas import ActionDecision, ReportDetail, ReportSummary

router = APIRouter(prefix="/reports", tags=["reports"])


async def enqueue_investigation(report_id: str) -> None:
    """Enqueue an investigation job in ARQ Redis."""
    s = get_settings()
    pool = await create_pool(RedisSettings.from_dsn(s.redis_url))
    try:
        await pool.enqueue_job("run_investigation", report_id)
    finally:
        await pool.aclose()


@router.post("", response_model=ReportSummary, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit("10/minute")
async def submit_report(
    request: Request,
    file: UploadFile,
    user: CurrentUser,
    session: Session,
) -> Report:
    """Accept an uploaded .eml file and enqueue it for agent investigation."""
    s = get_settings()
    if not (file.filename or "").lower().endswith(".eml"):
        raise HTTPException(400, "Upload a .eml file")
    raw = await file.read(s.max_upload_bytes + 1)
    if len(raw) > s.max_upload_bytes:
        raise HTTPException(413, "File too large")
    if not raw.strip():
        raise HTTPException(400, "Empty file")

    report = Report(reporter_id=user.id, raw_eml=raw)
    session.add(report)
    await session.flush()
    session.add(AuditLog(actor_id=user.id, action="report.submitted", report_id=report.id))
    await session.commit()
    await session.refresh(report)

    await enqueue_investigation(str(report.id))
    return report


@router.get("", response_model=list[ReportSummary])
async def list_reports(
    user: CurrentUser,
    session: Session,
    limit: int = 50,
    offset: int = 0,
) -> Sequence[Report]:
    """List reports (all for admins, own reports only for employees)."""
    q = select(Report).order_by(Report.created_at.desc()).limit(min(limit, 100)).offset(offset)
    if user.role != Role.admin:
        q = q.where(Report.reporter_id == user.id)
    return (await session.scalars(q)).all()


async def _get_report(session: Session, user: User, report_id: uuid.UUID) -> Report:
    q = (
        select(Report)
        .where(Report.id == report_id)
        .options(selectinload(Report.steps), selectinload(Report.actions))
    )
    report = await session.scalar(q)
    # 404 (not 403) to avoid leaking existence of other users' reports
    if report is None or (user.role != Role.admin and report.reporter_id != user.id):
        raise HTTPException(404, "Report not found")
    return report


@router.get("/{report_id}", response_model=ReportDetail)
async def get_report(report_id: uuid.UUID, user: CurrentUser, session: Session) -> Report:
    """Retrieve a single report with its investigation timeline and action requests."""
    return await _get_report(session, user, report_id)


@router.post("/{report_id}/actions/{action_id}")
async def decide_action(
    report_id: uuid.UUID,
    action_id: uuid.UUID,
    body: ActionDecision,
    admin: AdminUser,
    session: Session,
) -> dict[str, str]:
    """Approve or reject a proposed remediation action (admin only)."""
    action = await session.get(ActionRequest, action_id)
    if action is None or action.report_id != report_id:
        raise HTTPException(404, "Action not found")
    if action.status != ActionStatus.pending:
        raise HTTPException(409, "Already decided")
    action.status = ActionStatus.approved if body.approve else ActionStatus.rejected
    action.decided_by, action.decided_at = admin.id, datetime.now(UTC)
    session.add(
        AuditLog(
            actor_id=admin.id,
            action=f"action.{action.status.value}",
            report_id=report_id,
            meta={"kind": action.kind, "target": action.target},
        )
    )
    await session.commit()
    return {"status": action.status.value}
