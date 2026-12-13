"""/api/guardian: status, pause/resume and manual unblock from the dashboard."""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from src.api import auth
from src.api.database import get_db
from src.api.models import Base, MitigationAction, MitigationStatus
from src.api.routers import guardian as router_mod
from src.guardian import engine as guardian
from src.timeutils import utcnow
from tests.test_api import create_test_app


@pytest_asyncio.fixture(loop_scope="function")
async def ctx(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sessions = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    async def override_get_db():
        async with sessions() as session:
            yield session

    backend = SimpleNamespace(block=AsyncMock(), unblock=AsyncMock())
    monkeypatch.setattr(guardian, "_backend", backend)
    notify = AsyncMock()
    monkeypatch.setattr(router_mod, "notify_alert", notify)

    app = create_test_app()
    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as ac:
        yield SimpleNamespace(api=ac, sessions=sessions, backend=backend, notify=notify, app=app)
    app.dependency_overrides.clear()
    await engine.dispose()


async def _action(sessions, status=MitigationStatus.PENDING, ip="10.0.0.5"):
    async with sessions() as s:
        a = MitigationAction(src_ip=ip, action_type="dns_block", backend="adguard", status=status,
                             reason="DoS (score=0.97)", expires_at=utcnow() + timedelta(minutes=30))
        s.add(a)
        await s.commit()
        return a.id


async def test_status_defaults_to_not_paused(ctx):
    await _action(ctx.sessions)
    await _action(ctx.sessions, status=MitigationStatus.EXPIRED, ip="10.0.0.6")
    body = (await ctx.api.get("/api/guardian")).json()
    assert body["paused"] is False and body["changed_by"] is None
    assert [a["src_ip"] for a in body["active_actions"]] == ["10.0.0.5"]
    assert body["active_actions"][0]["status"] == "pending"


async def test_pause_then_resume(ctx):
    r = await ctx.api.post("/api/guardian/pause", json={"reason": "red-team"})
    assert r.status_code == 200
    assert r.json()["paused"] is True and r.json()["reason"] == "red-team"
    assert r.json()["changed_by"] == "dashboard"     # JWT off in tests: no user name
    assert "PAUSED" in ctx.notify.await_args.args[0]["attack_type"]
    assert (await ctx.api.get("/api/guardian")).json()["paused"] is True

    r = await ctx.api.post("/api/guardian/resume")
    assert r.status_code == 200 and r.json()["paused"] is False
    assert "RESUMED" in ctx.notify.await_args.args[0]["attack_type"]


async def test_pause_without_body(ctx):
    r = await ctx.api.post("/api/guardian/pause")
    assert r.status_code == 200 and r.json()["paused"] is True and r.json()["reason"] is None


async def test_undo_unblocks_and_marks_undone(ctx):
    aid = await _action(ctx.sessions)
    r = await ctx.api.post(f"/api/guardian/actions/{aid}/undo")
    assert r.status_code == 200
    assert r.json()["status"] == "undone" and r.json()["resolved_at"]
    ctx.backend.unblock.assert_awaited_once_with("10.0.0.5")
    assert (await ctx.api.get("/api/guardian")).json()["active_actions"] == []


async def test_undo_rejects_finished_and_missing_actions(ctx):
    aid = await _action(ctx.sessions, status=MitigationStatus.EXPIRED)
    assert (await ctx.api.post(f"/api/guardian/actions/{aid}/undo")).status_code == 409
    assert (await ctx.api.post("/api/guardian/actions/999/undo")).status_code == 404
    ctx.backend.unblock.assert_not_awaited()


async def test_undo_backend_failure_keeps_the_block_pending(ctx):
    aid = await _action(ctx.sessions)
    ctx.backend.unblock.side_effect = RuntimeError("AdGuard 401")
    r = await ctx.api.post(f"/api/guardian/actions/{aid}/undo")
    assert r.status_code == 502 and "AdGuard 401" in r.json()["detail"]
    async with ctx.sessions() as s:
        assert (await s.get(MitigationAction, aid)).status == MitigationStatus.PENDING


async def test_actions_history_newest_first(ctx):
    for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
        await _action(ctx.sessions, ip=ip)
    rows = (await ctx.api.get("/api/guardian/actions", params={"limit": 2})).json()
    assert [r["src_ip"] for r in rows] == ["10.0.0.3", "10.0.0.2"]


@pytest.mark.parametrize("role,path,expected", [
    ("viewer", "/pause", 403),
    ("analyst", "/pause", 200),
    ("analyst", "/resume", 403),
    ("admin", "/resume", 200),
])
async def test_role_policy_with_jwt(ctx, monkeypatch, role, path, expected):
    monkeypatch.setattr(auth, "is_enabled", lambda: True)
    ctx.app.dependency_overrides[auth.get_current_user] = lambda: {"sub": "ana", "role": role}
    r = await ctx.api.post(f"/api/guardian{path}")
    assert r.status_code == expected
    if expected == 200:
        assert r.json()["changed_by"] == "ana"
