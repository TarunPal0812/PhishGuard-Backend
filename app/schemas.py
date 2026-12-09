import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models import ActionStatus, ReportStatus, Role, Verdict


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    role: Role


class StepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    idx: int
    kind: str
    tool_name: str | None
    input: dict[str, Any] | None
    output: dict[str, Any] | None
    created_at: datetime


class ActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    kind: str
    target: str
    status: ActionStatus


class ReportSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    status: ReportStatus
    subject: str | None
    sender: str | None
    verdict: Verdict | None
    risk_score: int | None
    created_at: datetime


class ReportDetail(ReportSummary):
    confidence: float | None
    summary: str | None
    evidence: list[dict[str, Any]] | None
    recommended_action: str | None
    error: str | None
    steps: list[StepOut]
    actions: list[ActionOut]


class ActionDecision(BaseModel):
    approve: bool
