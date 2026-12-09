import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from arq.connections import RedisSettings

from app.agent.loop import investigate
from app.config import get_settings
from app.db import SessionLocal
from app.models import ActionRequest, AgentStep, AuditLog, Report, ReportStatus, Verdict
from app.services.email_parser import parse_eml

log = structlog.get_logger()


async def run_investigation(ctx: dict[str, Any], report_id: str) -> None:
    """ARQ background job that parses a reported email and runs the agent loop."""
    async with SessionLocal() as session:
        report = await session.get(Report, uuid.UUID(report_id))
        if report is None:
            return
        report_uuid = report.id
        report.status = ReportStatus.investigating
        await session.commit()

        idx = 0

        async def on_step(
            kind: str,
            tool: str | None,
            inp: dict[str, Any] | None,
            out: dict[str, Any] | None,
        ) -> None:
            nonlocal idx
            session.add(
                AgentStep(
                    report_id=report_uuid,
                    idx=idx,
                    kind=kind,
                    tool_name=tool,
                    input=inp,
                    output=out,
                )
            )
            idx += 1
            await session.commit()

        try:
            parsed = parse_eml(report.raw_eml)
            report.subject, report.sender = parsed.subject[:998], parsed.from_addr
            report.parsed = parsed.to_dict()
            result = await investigate(parsed, on_step)

            report.verdict = Verdict(result.verdict)
            report.risk_score = result.risk_score
            report.confidence = result.confidence
            report.summary = result.summary
            report.evidence = [e.model_dump() for e in result.evidence]
            report.recommended_action = result.recommended_action
            report.status = ReportStatus.completed

            if result.verdict != "safe":
                allowed_domains = parsed.domains | (
                    {parsed.from_domain} if parsed.from_domain else set()
                )
                for d in result.domains_to_block[:5]:
                    if d in allowed_domains:  # re-validate agent output
                        session.add(
                            ActionRequest(report_id=report.id, kind="block_domain", target=d)
                        )
            session.add(
                AuditLog(
                    action="investigation.completed",
                    report_id=report.id,
                    meta={"verdict": result.verdict, "steps": idx},
                )
            )
        except Exception as e:
            log.exception("investigation_failed", report_id=report_id)
            report.status = ReportStatus.failed
            report.error = f"{type(e).__name__}: {e}"[:500]
        finally:
            report.completed_at = datetime.now(UTC)
            await session.commit()


class WorkerSettings:
    """ARQ worker configuration."""

    functions = [run_investigation]
    redis_settings = RedisSettings.from_dsn(get_settings().redis_url)
    max_jobs = 5
    job_timeout = 180
    max_tries = 2
