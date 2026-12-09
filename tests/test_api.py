import uuid
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import ActionRequest, Report, Role, User
from app.security import create_access_token, hash_password


async def _create_user(session: AsyncSession, email: str, role: Role = Role.employee) -> User:
    user = User(email=email, password_hash=hash_password("very-long-password-123"), role=role)
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return user


async def test_register_and_login_flow(client: AsyncClient) -> None:
    r = await client.post(
        "/api/auth/register",
        json={"email": "alice@example.com", "password": "very-long-password-123"},
    )
    assert r.status_code == 201

    login = await client.post(
        "/api/auth/login",
        data={"username": "alice@example.com", "password": "very-long-password-123"},
    )
    assert login.status_code == 200
    body = login.json()
    assert body["role"] == "employee"
    assert body["access_token"]


async def test_submit_report_validation_and_cross_user_isolation(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.api.reports.enqueue_investigation", AsyncMock())

    alice = await _create_user(db_session, "alice2@example.com")
    bob = await _create_user(db_session, "bob@example.com")
    alice_headers = {"Authorization": f"Bearer {create_access_token(alice.id, alice.role.value)}"}
    bob_headers = {"Authorization": f"Bearer {create_access_token(bob.id, bob.role.value)}"}

    # Reject non-.eml extension
    bad_ext = await client.post(
        "/api/reports",
        headers=alice_headers,
        files={"file": ("note.txt", b"hello", "text/plain")},
    )
    assert bad_ext.status_code == 400

    # Reject oversized upload
    oversized = await client.post(
        "/api/reports",
        headers=alice_headers,
        files={"file": ("big.eml", b"x" * 5_000_005, "message/rfc822")},
    )
    assert oversized.status_code == 413

    # Valid upload
    ok = await client.post(
        "/api/reports",
        headers=alice_headers,
        files={"file": ("phish.eml", b"Subject: Hi\n\nTest", "message/rfc822")},
    )
    assert ok.status_code == 202
    report_id = ok.json()["id"]

    # Bob cannot access Alice's report (404, not 403)
    bob_get = await client.get(f"/api/reports/{report_id}", headers=bob_headers)
    assert bob_get.status_code == 404


async def test_admin_can_approve_action_but_employee_cannot(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    emp = await _create_user(db_session, "emp@example.com", Role.employee)
    admin = await _create_user(db_session, "admin@example.com", Role.admin)
    report = Report(id=uuid.uuid4(), reporter_id=emp.id, raw_eml=b"Subject: Test\n\nHi")
    action = ActionRequest(
        id=uuid.uuid4(), report_id=report.id, kind="block_domain", target="evil.xyz"
    )
    db_session.add_all([report, action])
    await db_session.commit()

    emp_headers = {"Authorization": f"Bearer {create_access_token(emp.id, emp.role.value)}"}
    admin_headers = {"Authorization": f"Bearer {create_access_token(admin.id, admin.role.value)}"}

    r_emp = await client.post(
        f"/api/reports/{report.id}/actions/{action.id}",
        headers=emp_headers,
        json={"approve": True},
    )
    assert r_emp.status_code == 403

    r_admin = await client.post(
        f"/api/reports/{report.id}/actions/{action.id}",
        headers=admin_headers,
        json={"approve": True},
    )
    assert r_admin.status_code == 200
    assert r_admin.json()["status"] == "approved"
