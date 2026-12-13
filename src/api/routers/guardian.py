"""Guardian control from the dashboard: status, pause/resume and manual unblock.

GET  /api/guardian                      status, config and active blocks
GET  /api/guardian/actions              recent mitigation actions
POST /api/guardian/pause                stop new auto-blocks (analyst/admin)
POST /api/guardian/resume               allow auto-blocks again (admin only)
POST /api/guardian/actions/{id}/undo    lift one block now (analyst/admin)

Pausing is the safe direction, so analysts may do it; resuming re-arms automatic
blocking and needs an admin. GUARDIAN_ENABLED still decides whether the Guardian
runs at all: these endpoints cannot start it on a deployment where it is off.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import (
    GUARDIAN_ALERT_SOURCES,
    GUARDIAN_BLOCK_MINUTES,
    GUARDIAN_ENABLED,
    GUARDIAN_MIN_SEVERITY,
    GUARDIAN_WHITELIST,
)
from ...enrichment.notifications import notify_alert
from ...guardian import engine as guardian
from ..auth import require_role
from ..database import get_db
from ..models import MitigationAction, MitigationStatus

router = APIRouter(prefix="/api/guardian", tags=["guardian"])

_READ = require_role("admin", "analyst", "viewer")
_WRITE = require_role("admin", "analyst")
_ADMIN = require_role("admin")

_UNDOABLE = (MitigationStatus.PENDING, MitigationStatus.CONFIRMED)


class PauseRequest(BaseModel):
    reason: Optional[str] = Field(default=None, max_length=500)


def _who(user: Optional[dict]) -> str:
    # user is None when JWT auth is off (API key or AUTH_DISABLED): name the channel instead
    return (user or {}).get("sub") or "dashboard"


def _iso(dt) -> Optional[str]:
    return dt.isoformat() if dt else None


def _action_out(a: MitigationAction) -> dict:
    return {
        "id": a.id,
        "src_ip": a.src_ip,
        "action_type": a.action_type,
        "backend": a.backend,
        "status": a.status.value if hasattr(a.status, "value") else a.status,
        "reason": a.reason,
        "alert_id": a.alert_id,
        "created_at": _iso(a.created_at),
        "expires_at": _iso(a.expires_at),
        "resolved_at": _iso(a.resolved_at),
    }


async def _status(db: AsyncSession) -> dict:
    state = await guardian.get_state(db)
    active = (await db.execute(
        select(MitigationAction)
        .where(MitigationAction.status.in_(_UNDOABLE))
        .order_by(MitigationAction.id.desc())
    )).scalars().all()
    return {
        "enabled": GUARDIAN_ENABLED,
        "paused": bool(state and state.paused),
        "changed_at": _iso(state.changed_at) if state else None,
        "changed_by": state.changed_by if state else None,
        "reason": state.reason if state else None,
        "min_severity": GUARDIAN_MIN_SEVERITY,
        "alert_sources": sorted(GUARDIAN_ALERT_SOURCES),
        "block_minutes": GUARDIAN_BLOCK_MINUTES,
        "whitelist": sorted(GUARDIAN_WHITELIST),
        "active_actions": [_action_out(a) for a in active],
    }


async def _notify(text: str) -> None:
    await notify_alert({
        "severity": "high", "src_ip": "guardian", "dst_ip": "-",
        "attack_type": text, "ensemble_score": 1.0, "triggered_rules": [],
    })


@router.get("")
async def guardian_status(db: AsyncSession = Depends(get_db), _user=Depends(_READ)):
    return await _status(db)


@router.get("/actions")
async def list_actions(
    limit: int = Query(50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _user=Depends(_READ),
):
    rows = (await db.execute(
        select(MitigationAction).order_by(MitigationAction.id.desc()).limit(limit)
    )).scalars().all()
    return [_action_out(a) for a in rows]


@router.post("/pause")
async def pause(body: PauseRequest = PauseRequest(), db: AsyncSession = Depends(get_db),
                user=Depends(_WRITE)):
    who = _who(user)
    await guardian.set_paused(db, True, who, body.reason)
    await _notify(f"Guardian PAUSED by {who}: {body.reason or 'no reason given'}")
    return await _status(db)


@router.post("/resume")
async def resume(db: AsyncSession = Depends(get_db), user=Depends(_ADMIN)):
    who = _who(user)
    await guardian.set_paused(db, False, who, None)
    await _notify(f"Guardian RESUMED by {who}")
    return await _status(db)


@router.post("/actions/{action_id}/undo")
async def undo(action_id: int, db: AsyncSession = Depends(get_db), user=Depends(_WRITE)):
    action = await db.get(MitigationAction, action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="Action not found")
    if action.status not in _UNDOABLE:
        raise HTTPException(status_code=409, detail=f"Action is already {action.status.value}")
    try:
        await guardian.undo_action(db, action)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Unblock failed at the backend: {exc}") from exc
    await _notify(f"Guardian block on {action.src_ip} lifted by {_who(user)} (action #{action.id})")
    return _action_out(action)
