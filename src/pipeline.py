"""Detection pipeline callback — processes completed flows through all engines.

Extracted from main.py to separate the detection logic from the CLI entry point.
Handles: trusted-outbound filtering, engine scoring, dedup, alert persistence.
"""

import logging
import queue
import socket
import threading
import time
import concurrent.futures
import numpy as np
from typing import List, Optional, Tuple

from .config import (
    DATABASE_URL, DEDUP_WINDOW_SECS, TRUSTED_OUTBOUND,
    ASSET_INVENTORY_ENABLED, ASSET_FLUSH_SECS,
    DRIFT_ENABLED, DRIFT_WINDOW_FLOWS, DRIFT_MIN_FLOWS, DRIFT_FEATURE_Z,
    DRIFT_WARN_FRACTION, DRIFT_CRIT_FRACTION,
    BASELINE_MIN_VECTORS, BASELINE_MIN_SRC_IPS, BASELINE_MIN_ELAPSED_SECS, BASELINE_MIN_PORT_ENTROPY,
    BASELINE_EXCLUDE_SOURCES,
)
from .engines.registry import supervised, iforest, lstm, baseline as baseline_engine, rules, ensemble
from .ensemble.scorer import EngineScores, severity_from_score
from .features.flow_extractor import FlowRecord, FLOW_FEATURE_NAMES
from .dedup import alert_dedup_key
from .labels import is_benign
from .monitoring.feature_drift import FeatureDriftMonitor
from .inventory.assets import AssetTracker, flush as flush_assets
from .unsupervised.collector import BaselineCollector
from .unsupervised.triggers import CompositeTrigger
from .unsupervised.window_trainer import WindowTrainer
from .enrichment.threat_intel import check_ip as ti_check_ip, check_ja3 as ti_check_ja3, get_store as ti_get_store

logger = logging.getLogger(__name__)

# ── Unsupervised baseline collector (lazily initialised) ───────────────────
_baseline_collector: Optional[BaselineCollector] = None
_window_trainer: Optional[WindowTrainer] = None
_baseline_collector_lock = threading.Lock()


def _notify_drift(report: dict) -> None:
    """Send a drift notice on the existing channels without blocking the capture worker."""
    import asyncio
    from .enrichment.notifications import notify_alert

    payload = {
        "severity": "critical" if report["verdict"] == "critical" else "high",
        "src_ip": "model-drift",
        "dst_ip": "-",
        "attack_type": (
            f"Feature drift {report['verdict']}: {report['drifted_features']}/{len(FLOW_FEATURE_NAMES)} "
            f"flow features shifted by >= {DRIFT_FEATURE_Z} training std over {report['flows_in_window']} flows"
        ),
        "ensemble_score": report["drifted_fraction"],
        "triggered_rules": [],
    }
    threading.Thread(target=lambda: asyncio.run(notify_alert(payload)), daemon=True).start()


def _drift_baseline():
    stats = getattr(supervised, "scaler_stats", lambda: None)()
    return stats  # (mean, std) from the FT-Transformer scaler, None for the RF fallback


feature_drift_monitor = FeatureDriftMonitor(
    FLOW_FEATURE_NAMES,
    window_flows=DRIFT_WINDOW_FLOWS,
    feature_z=DRIFT_FEATURE_Z,
    warn_fraction=DRIFT_WARN_FRACTION,
    crit_fraction=DRIFT_CRIT_FRACTION,
    min_flows=DRIFT_MIN_FLOWS,
    baseline_loader=_drift_baseline,
    on_verdict_worse=_notify_drift,
)


def get_baseline_collector() -> Optional[BaselineCollector]:
    """Return the global BaselineCollector, or None if not yet initialised."""
    return _baseline_collector


def get_window_trainer() -> Optional[WindowTrainer]:
    """Return the global WindowTrainer, or None if not yet initialised."""
    return _window_trainer


def init_baseline_collector(enabled: bool = True) -> None:
    """Initialise the global unsupervised baseline collector.

    Safe to call multiple times; subsequent calls are no-ops.
    Also starts the background Prometheus scrape / progress-log thread.
    """
    global _baseline_collector, _window_trainer
    with _baseline_collector_lock:
        if _baseline_collector is not None:
            return
        trainer = WindowTrainer(on_trained=baseline_engine.reload_from_mlflow_baseline)
        trigger = CompositeTrigger(
            min_total_vectors=BASELINE_MIN_VECTORS,
            min_distinct_src_ips=BASELINE_MIN_SRC_IPS,
            min_elapsed_sec=BASELINE_MIN_ELAPSED_SECS,
            min_dst_port_entropy_bits=BASELINE_MIN_PORT_ENTROPY,
        )
        _baseline_collector = BaselineCollector(
            trigger=trigger,
            on_window_ready=trainer.train_window,
            enabled=enabled,
            exclude_sources=BASELINE_EXCLUDE_SOURCES,
        )
        _window_trainer = trainer

    logger.info("Unsupervised baseline collector initialised (enabled=%s)", enabled)

# ── Alert persistence (async writer thread) ────────────────────────────────
_db_engine = None
_SessionLocal = None
_alert_queue: queue.Queue = queue.Queue(maxsize=1000)
_writer_thread: Optional[threading.Thread] = None
_writer_stop = threading.Event()


def _init_db():
    global _db_engine, _SessionLocal
    if _SessionLocal is not None:
        return
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from .api.models import Base
    sync_url = DATABASE_URL.replace("+aiosqlite", "").replace("+asyncpg", "+psycopg2")
    _db_engine = create_engine(sync_url, echo=False)
    Base.metadata.create_all(_db_engine)
    _SessionLocal = sessionmaker(bind=_db_engine)


def _write_alert(item) -> None:
    _init_db()
    from datetime import datetime, timezone
    from .api.models import Alert
    record, scores, result, severity, triggered, ja3_info, payload_matches, *rest = item
    flow_vec = rest[0] if rest else None
    dedup = rest[1] if len(rest) > 1 else None
    session = _SessionLocal()
    try:
        rule = _suppressing_rule(session, record, scores, severity)
        if rule is not None:
            # The "[ALERT]" line is logged at detection time, before this check, so it also
            # covers alerts that end up here. "[SUPPRESSED]" lets them be counted separately.
            logger.info(
                "[SUPPRESSED] src=%s | dst=%s | dport=%s | score=%.3f | type=%s | rule=#%d",
                record.src_ip, record.dst_ip, record.key[3] or "-", result.score,
                scores.attack_type, rule.id,
            )
            if dedup is not None:
                _release_dedup(*dedup)
            return
        from .enrichment.geoip import lookup as geoip_lookup
        from .enrichment.mitre import enrich as mitre_enrich
        alert = Alert(
            source="detector",
            timestamp=datetime.now(timezone.utc),
            src_ip=record.src_ip,
            dst_ip=record.dst_ip,
            src_port=record.key[2] or None,
            dst_port=record.key[3] or None,
            protocol=record.key[4],
            attack_type=scores.attack_type,
            severity=severity,
            ensemble_score=result.score,
            engine_scores={
                "supervised": scores.supervised,
                "isolation_forest": scores.isolation_forest,
                **({"lstm": scores.lstm} if scores.lstm is not None else {}),
                "rules": scores.rules,
                **({"baseline": scores.baseline} if scores.baseline is not None else {}),
            },
            triggered_rules=triggered,
            # Kept so analyst labels (tp/fp) can be exported as training rows (cnds#7)
            flow_features=[float(x) for x in flow_vec] if flow_vec is not None else None,
            # Stored so a triggered payload:* rule can be audited (issue #21)
            payload_matches=payload_matches or None,
            src_geo=geoip_lookup(record.src_ip),
            mitre_techniques=mitre_enrich(scores.attack_type, triggered),
            ja3_hash=ja3_info["hash"] if ja3_info else None,
            ja3_string=ja3_info["string"] if ja3_info else None,
        )
        session.add(alert)
        session.commit()
    finally:
        session.close()


_SUPPRESS_TTL = 10.0
_suppress_cache: list = []
_suppress_ts: float = 0.0


def _suppressing_rule(session, record, scores, severity):
    """Sync twin of enrichment.suppression.find_suppressing_rule for the detector's writer thread."""
    global _suppress_cache, _suppress_ts
    from .api.models import SuppressionRule
    from .enrichment.suppression import rule_matches
    from .timeutils import utcnow
    if time.time() - _suppress_ts >= _SUPPRESS_TTL:
        try:
            rules = session.query(SuppressionRule).filter(SuppressionRule.expires_at > utcnow()).all()
            # Detach them while fully loaded: the cache outlives this session, and the
            # writer's commit would otherwise expire them, so every alert in the next TTL
            # failed with DetachedInstanceError and was dropped.
            for r in rules:
                session.expunge(r)
            _suppress_cache = rules
        except Exception as e:  # a failed refresh must never drop the alert: keep the stale cache
            logger.warning("Suppression rule refresh failed, using cached rules: %s", e)
            session.rollback()
        _suppress_ts = time.time()
    for rule in _suppress_cache:
        if rule_matches(rule, record.src_ip, record.dst_ip, scores.attack_type, severity,
                        record.key[3] or None, record.key[2] or None):
            return rule
    return None


def _writer_loop():
    while not _writer_stop.is_set():
        try:
            item = _alert_queue.get(timeout=0.5)
        except queue.Empty:
            continue
        try:
            _write_alert(item)
        except Exception as e:
            logger.error("Failed to persist alert: %s", e)
        finally:
            _alert_queue.task_done()


def _start_writer():
    global _writer_thread
    if _writer_thread is not None:
        return
    _writer_stop.clear()
    _writer_thread = threading.Thread(target=_writer_loop, daemon=True, name="alert-writer")
    _writer_thread.start()


def _persist_alert(record, scores, result, severity, triggered, ja3_info=None, payload_matches=None, flow_vec=None,
                   dedup=None):
    """Queue an alert for the writer thread.

    ``dedup`` is the ``(key, stamp)`` this alert took in the dedup cache; the writer gives
    the slot back when a suppression rule drops the alert (see _release_dedup).
    """
    _start_writer()
    try:
        _alert_queue.put_nowait((record, scores, result, severity, triggered, ja3_info, payload_matches, flow_vec,
                                 dedup))
    except queue.Full:
        logger.warning("Alert queue full — dropping alert for %s", record.src_ip)


# ── Asset inventory (cnds#13) ──────────────────────────────────────────────
asset_tracker = AssetTracker()
_asset_flusher: Optional[threading.Thread] = None
_asset_stop = threading.Event()


def _flush_assets_now() -> None:
    drained = asset_tracker.drain()
    if not drained:
        return
    _init_db()
    session = _SessionLocal()
    try:
        flush_assets(session, drained)
    except Exception as e:
        session.rollback()
        logger.error("Asset inventory flush failed: %s", e)
    finally:
        session.close()


def _asset_flush_loop() -> None:
    while not _asset_stop.wait(ASSET_FLUSH_SECS):
        _flush_assets_now()


def _start_asset_flusher() -> None:
    global _asset_flusher
    if _asset_flusher is not None:
        return
    _asset_stop.clear()
    _asset_flusher = threading.Thread(target=_asset_flush_loop, daemon=True, name="asset-flusher")
    _asset_flusher.start()


def drain_alert_queue(timeout: float = 5.0) -> None:
    """Signal the writer to stop and wait for pending alerts to flush."""
    _writer_stop.set()
    if ASSET_INVENTORY_ENABLED:
        _asset_stop.set()
        _flush_assets_now()
    if _writer_thread is not None and _writer_thread.is_alive():
        _writer_thread.join(timeout=timeout)
        if _writer_thread.is_alive():
            logger.warning("Alert writer did not finish within %.1fs — some alerts may be lost", timeout)


# ── Trusted outbound DNS cache ─────────────────────────────────────────────
_dns_cache: dict = {}
_DNS_CACHE_TTL = 3600
_dns_lock = threading.Lock()
_dns_executor = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="dns-resolve")


def _resolve_hostname(ip: str) -> str:
    now = time.time()
    with _dns_lock:
        entry = _dns_cache.get(ip)
        if entry and now < entry[1]:
            return entry[0]
    try:
        fut = _dns_executor.submit(socket.gethostbyaddr, ip)
        hostname = fut.result(timeout=2.0)[0]
    except Exception:
        hostname = ""
    with _dns_lock:
        _dns_cache[ip] = (hostname, now + _DNS_CACHE_TTL)
    return hostname


def _is_trusted_outbound(src_ip: str, dst_ip: str) -> bool:
    if not TRUSTED_OUTBOUND:
        return False
    trusted_domains = TRUSTED_OUTBOUND.get(src_ip)
    if not trusted_domains:
        return False
    hostname = _resolve_hostname(dst_ip)
    return bool(hostname) and any(hostname.endswith(d) for d in trusted_domains)


# ── Alert deduplication ────────────────────────────────────────────────────
_dedup_cache: dict = {}
_dedup_lock = threading.Lock()
_dedup_last_cleanup: float = 0.0


def _threat_intel_hits(record: FlowRecord, ja3_info: Optional[dict]) -> Tuple[bool, bool]:
    """(malicious IP, malicious JA3) for the flow; also keeps the background refresh alive."""
    ti_malicious, _ = ti_check_ip(record.src_ip)
    if not ti_malicious:
        ti_malicious, _ = ti_check_ip(record.dst_ip)
    ti_ja3_malicious = False
    if ja3_info and ja3_info.get("hash"):
        ti_ja3_malicious, _ = ti_check_ja3(ja3_info["hash"])
    # Ensure threat intel refresh happens in background
    ti_get_store()
    return ti_malicious, ti_ja3_malicious


def _score_supervised(scores: EngineScores, flow_vec: np.ndarray, payload_features: Optional[np.ndarray]) -> None:
    if not supervised.is_available:
        return
    # Class-level lookup: only engines that really implement it (FTTransformerEngine).
    if callable(getattr(type(supervised), "predict_with_novelty", None)):
        result = supervised.predict_with_novelty(flow_vec, payload_features)
        if result:
            label, conf, scores.novelty = result
    else:
        result = supervised.predict(flow_vec, payload_features)
        if result:
            label, conf = result
    if result:
        scores.supervised = 0.0 if is_benign(label) else conf
        scores.attack_type = label
        scores.supervised_confidence = conf


def _score_host_engines(scores: EngineScores, record: FlowRecord, host_vec: Optional[np.ndarray]) -> None:
    """IsolationForest, LSTM and baseline scores; they all need the per-host vector."""
    if host_vec is None:
        return
    if iforest.is_available:
        scores.isolation_forest = iforest.anomaly_score(host_vec)
    # Zero-weight LSTM is skipped: it cannot move the score, and the shipped demo
    # model saturates at 1.0 on real traffic, which only misleads analysts.
    if lstm.is_available and ensemble.has_weight("lstm"):
        lstm.update(record.src_ip, host_vec)
        scores.lstm = lstm.anomaly_score(record.src_ip)
    # Baseline engine: update ring buffer and score before feeding the collector,
    # so the same host_vec contributes to both inference and the training window.
    if baseline_engine.is_available:
        baseline_engine.update(record.src_ip, host_vec)
        scores.baseline = baseline_engine.anomaly_score(record.src_ip, host_vec)
    if _baseline_collector is not None:
        _baseline_collector.observe(record, host_vec)


def _is_duplicate_alert(dedup_key: tuple) -> bool:
    """True when the same key (see src/dedup.py) fired within DEDUP_WINDOW_SECS.

    Otherwise records the alert and, every 300 s, drops the expired entries.
    """
    global _dedup_last_cleanup
    now = time.time()
    with _dedup_lock:
        last_fired = _dedup_cache.get(dedup_key, 0.0)
        if now - last_fired < DEDUP_WINDOW_SECS:
            return True
        _dedup_cache[dedup_key] = now
        if now - _dedup_last_cleanup > 300:
            cutoff = now - DEDUP_WINDOW_SECS
            stale = [k for k, t in _dedup_cache.items() if t < cutoff]
            for k in stale:
                del _dedup_cache[k]
            _dedup_last_cleanup = now
    return False


def _release_dedup(dedup_key: tuple, stamp: Optional[float]) -> None:
    """Give back a dedup slot taken by an alert that a suppression rule then dropped.

    Without this a suppressed flow (e.g. a known monitoring probe) hid every later alert
    with the same key for DEDUP_WINDOW_SECS: in cnds-red-team killchain-01 the first
    port_scan-tagged flow was a blackbox probe suppressed by rule #8, and the real scan
    behind it was folded away. Only the slot this alert took is released; one taken
    since by a newer alert is kept.
    """
    if stamp is None:
        return
    with _dedup_lock:
        if _dedup_cache.get(dedup_key) == stamp:
            del _dedup_cache[dedup_key]


def _log_alert(record: FlowRecord, scores: EngineScores, result, triggered: List[str], ja3_info: Optional[dict]) -> None:
    parts = [
        f"src={record.src_ip}",
        f"dst={record.dst_ip}",
        f"score={result.score:.3f}",
        f"engines={result.active_engines}",
    ]
    if not is_benign(scores.attack_type):
        parts.append(f"type={scores.attack_type}")
    if triggered:
        parts.append(f"rules={triggered}")
    if ja3_info:
        parts.append(f"ja3={ja3_info['hash']}")
    if scores.novelty is not None:
        parts.append(f"novelty={scores.novelty:.4f}")

    logger.warning("[ALERT] %s", " | ".join(parts), extra={
        "src_ip": record.src_ip,
        "dst_ip": record.dst_ip,
        "ensemble_score": result.score,
        "attack_type": scores.attack_type,
        "triggered_rules": triggered,
        "active_engines": result.active_engines,
        "ja3_hash": ja3_info["hash"] if ja3_info else None,
        "novelty_score": scores.novelty,
    })


def _log_novelty_shadow(record: FlowRecord, scores: EngineScores, result) -> None:
    """Shadow mode: report flows the Hopfield scorer finds unfamiliar but the ensemble let through.

    Log only (no alert, no DB row, no Guardian action); deduped per src_ip like alerts.
    """
    if scores.novelty is None:
        return
    scorer = getattr(supervised, "novelty_scorer", None)
    if scorer is None or not scorer.is_novel(scores.novelty):
        return
    if _is_duplicate_alert((record.src_ip, "novelty-shadow")):
        return
    logger.warning(
        "[NOVELTY-SHADOW] src=%s | dst=%s | novelty=%.4f | threshold=%.4f | score=%.3f | type=%s",
        record.src_ip, record.dst_ip, scores.novelty, scorer.threshold, result.score,
        scores.attack_type,
        extra={
            "src_ip": record.src_ip,
            "dst_ip": record.dst_ip,
            "novelty_score": scores.novelty,
            "novelty_threshold": scorer.threshold,
            "ensemble_score": result.score,
            "attack_type": scores.attack_type,
        },
    )


def on_flow_complete(
    record: FlowRecord,
    flow_vec: np.ndarray,
    host_vec: Optional[np.ndarray],
    payload_matches: List[str],
    payload_features: Optional[np.ndarray] = None,
    ja3_info: Optional[dict] = None,
) -> None:
    """Called by the Dispatcher when a flow expires."""
    if _is_trusted_outbound(record.src_ip, record.dst_ip):
        return

    ti_malicious, ti_ja3_malicious = _threat_intel_hits(record, ja3_info)

    if ASSET_INVENTORY_ENABLED:
        _start_asset_flusher()
        asset_tracker.observe(record.src_ip, record.dst_ip, record.key[3] or None)

    scores = EngineScores()

    if DRIFT_ENABLED:
        feature_drift_monitor.observe(flow_vec)

    _score_supervised(scores, flow_vec, payload_features)
    _score_host_engines(scores, record, host_vec)

    rule_score, triggered = rules.evaluate(record, flow_vec, payload_matches, ja3_info)
    scores.rules = rule_score
    scores.triggered_rules = triggered
    scores.ti_malicious_ip = ti_malicious
    scores.ti_malicious_ja3 = ti_ja3_malicious

    result = ensemble.score(scores)
    if not result.is_anomaly:
        _log_novelty_shadow(record, scores, result)
        return

    severity = severity_from_score(result.score, scores.attack_type)
    dedup_key = alert_dedup_key(record.src_ip, scores.attack_type, triggered)
    if _is_duplicate_alert(dedup_key):
        return
    with _dedup_lock:
        stamp = _dedup_cache.get(dedup_key)

    _log_alert(record, scores, result, triggered, ja3_info)
    _persist_alert(record, scores, result, severity, triggered, ja3_info, payload_matches, flow_vec=flow_vec,
                   dedup=(dedup_key, stamp))
