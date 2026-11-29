"""Unified prediction endpoint — runs all engines and returns ensemble result."""

import asyncio
import logging
from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
import numpy as np

from ..auth import require_role
from ..database import get_db
from ..models import Alert
from ..schemas import PredictRequest, PredictResponse, EngineScoresOut
from .websocket import broadcast_alert
from ..metrics import inc_alert, inc_suppressed, observe_ensemble_score
from ...engines.registry import supervised as _supervised, iforest as _iforest, lstm as _lstm, rules as _rules, ensemble as _ensemble
from ...ensemble.scorer import EngineScores, severity_from_score
from ...features.flow_extractor import FlowRecord
from ...labels import is_benign
from ...enrichment import geoip
from ...enrichment.mitre import enrich as mitre_enrich
from ...enrichment.correlation import correlate_alert
from ...enrichment.suppression import find_suppressing_rule
from ...enrichment.notifications import notify_alert
from ...enrichment.confidence_decay import apply_decay
from ...enrichment.ip_lists import is_allowlisted, is_blocklisted
from ...config import ENSEMBLE_THRESHOLD, DEDUP_WINDOW_SECS
from ...dedup import alert_dedup_key
from ...timeutils import utcnow

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["predict"])

# API-side dedup cache: (src_ip, attack_type) -> last_alert_timestamp
_api_dedup: dict = {}
_api_dedup_lock = asyncio.Lock()


# /predict creates alerts and can trigger Guardian actions, so it needs a write role
# when JWT auth is enabled (a no-op otherwise).
@router.post("/predict", response_model=PredictResponse,
             dependencies=[Depends(require_role("admin", "analyst"))])
async def predict(body: PredictRequest, db: AsyncSession = Depends(get_db)):
    # Allowlist: skip detection entirely
    if is_allowlisted(body.src_ip):
        return PredictResponse(
            src_ip=body.src_ip, ensemble_score=0.0, is_anomaly=False,
            severity="low", attack_type=None,
            engine_scores=EngineScoresOut(), active_engines=[], alert_id=None,
        )

    # Blocklist: auto-flag
    if is_blocklisted(body.src_ip):
        return PredictResponse(
            src_ip=body.src_ip, ensemble_score=1.0, is_anomaly=True,
            severity="critical", attack_type="Blocklisted",
            engine_scores=EngineScoresOut(), active_engines=["blocklist"], alert_id=None,
        )

    flow_vec  = np.array(body.flow_features,  dtype=np.float32) if body.flow_features  else None
    host_vec  = np.array(body.host_features,  dtype=np.float32) if body.host_features  else None
    pay_vec   = np.array(body.payload_features, dtype=np.float32) if body.payload_features else None
    payload   = body.payload_matches or []

    # --- Run all available engines ---
    scores = EngineScores()

    # Supervised (needs flow features)
    if flow_vec is not None and _supervised.is_available:
        result = _supervised.predict(flow_vec, pay_vec)
        if result:
            label, conf = result
            scores.supervised = 0.0 if is_benign(label) else conf
            scores.attack_type = label
            scores.supervised_confidence = conf
        else:
            scores.supervised = 0.0

    # Isolation Forest (needs host features)
    if host_vec is not None and _iforest.is_available:
        scores.isolation_forest = _iforest.anomaly_score(host_vec)

    # LSTM (needs host features in per-IP buffer)
    if host_vec is not None and _lstm.is_available and _ensemble.has_weight("lstm"):
        _lstm.update(body.src_ip, host_vec)
        scores.lstm = _lstm.anomaly_score(body.src_ip)

    # Rules (uses a minimal FlowRecord proxy or payload alone)
    if flow_vec is not None:
        proxy = FlowRecord(
            key=(body.src_ip, body.dst_ip or "", body.src_port or 0,
                 body.dst_port or 0, body.protocol or 0),
        )
        proxy.fwd_lengths = [int(flow_vec[3])] if flow_vec is not None else []
        proxy.start_time = 0.0
        proxy.last_time = float(flow_vec[0]) if flow_vec is not None else 1.0

        rule_score, triggered = _rules.evaluate(proxy, flow_vec, payload)
        scores.rules = rule_score
        scores.triggered_rules = triggered
    elif payload:
        scores.rules = 1.0
        scores.triggered_rules = [f"payload:{m}" for m in payload]

    # --- Ensemble ---
    result = _ensemble.score(scores)

    # Confidence decay for repeated alerts from this IP.
    # NOTE: decay runs before dedup — both deduplicated and persisted alerts consume
    # the decay budget. If the same IP changes attack type within DEDUP_WINDOW_SECS,
    # the new type's first detection inherits the decayed score from prior traffic.
    # Move apply_decay after the dedup check if you want decay only on persisted alerts.
    decayed_score = apply_decay(body.src_ip, result.score)
    result.score = decayed_score
    result.is_anomaly = decayed_score >= ENSEMBLE_THRESHOLD

    severity = severity_from_score(result.score, scores.attack_type)

    # Record score distribution regardless of whether it becomes an alert
    observe_ensemble_score(result.score, result.is_anomaly)

    # GeoIP enrichment
    geo = geoip.lookup(body.src_ip)

    # MITRE ATT&CK mapping
    mitre = mitre_enrich(scores.attack_type, scores.triggered_rules)

    # --- Persist alert if anomaly (with dedup) ---
    alert_id = None
    suppression_reason = None
    if result.is_anomaly:
        dedup_key = alert_dedup_key(body.src_ip, scores.attack_type, scores.triggered_rules)
        now = datetime.now(timezone.utc)
        async with _api_dedup_lock:
            last = _api_dedup.get(dedup_key)
            if last and (now - last).total_seconds() < DEDUP_WINDOW_SECS:
                # Duplicate — return result without persisting
                inc_suppressed("dedup")
                return PredictResponse(
                    src_ip=body.src_ip, ensemble_score=result.score,
                    is_anomaly=True, severity=severity,
                    attack_type=scores.attack_type,
                    engine_scores=EngineScoresOut(
                        supervised=scores.supervised, isolation_forest=scores.isolation_forest,
                        lstm=scores.lstm, rules=scores.rules,
                        attack_type=scores.attack_type, triggered_rules=scores.triggered_rules,
                    ),
                    active_engines=result.active_engines, alert_id=None, src_geo=geo,
                    mitre_techniques=mitre,
                )
            _api_dedup[dedup_key] = now
        alert = Alert(
            source="api",
            timestamp=utcnow(),
            src_ip=body.src_ip,
            dst_ip=body.dst_ip,
            src_port=body.src_port,
            dst_port=body.dst_port,
            protocol=body.protocol,
            attack_type=scores.attack_type,
            severity=severity,
            ensemble_score=result.score,
            engine_scores={
                "supervised":       scores.supervised,
                "isolation_forest": scores.isolation_forest,
                **({"lstm": scores.lstm} if scores.lstm is not None else {}),
                "rules":            scores.rules,
            },
            triggered_rules=scores.triggered_rules,
            flow_features=body.flow_features,
            host_features=body.host_features,
            payload_matches=payload,
            src_geo=geo,
            mitre_techniques=mitre,
        )
        db.add(alert)
        await db.flush()

        # Check suppression rules
        rule = await find_suppressing_rule(alert, db)
        if rule is not None:
            inc_suppressed("suppression_rule")
            suppression_reason = f"rule #{rule.id}" + (f": {rule.reason}" if rule.reason else "")
            await db.rollback()
        else:
            # Alert correlation
            await correlate_alert(alert, db)
            await db.commit()
            await db.refresh(alert)
            alert_id = alert.id

            alert_payload = {
                "id": alert_id,
                "src_ip": body.src_ip,
                "dst_ip": body.dst_ip,
                "ensemble_score": result.score,
                "severity": severity,
                "attack_type": scores.attack_type,
                "triggered_rules": scores.triggered_rules,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "src_geo": geo,
            }
            await broadcast_alert(alert_payload)
            await notify_alert(alert_payload)
            # Primary engine: the highest-scoring active engine
            primary_engine = max(
                result.active_engines,
                key=lambda e: getattr(scores, e, 0.0) or 0.0,
                default="ensemble",
            )
            inc_alert(severity, engine=primary_engine)

    return PredictResponse(
        src_ip=body.src_ip,
        ensemble_score=result.score,
        is_anomaly=result.is_anomaly,
        severity=severity,
        attack_type=scores.attack_type,
        engine_scores=EngineScoresOut(
            supervised=scores.supervised,
            isolation_forest=scores.isolation_forest,
            lstm=scores.lstm,
            rules=scores.rules,
            attack_type=scores.attack_type,
            triggered_rules=scores.triggered_rules,
        ),
        active_engines=result.active_engines,
        alert_id=alert_id,
        suppressed=suppression_reason is not None,
        suppression_reason=suppression_reason,
        src_geo=geo,
        mitre_techniques=mitre,
    )
