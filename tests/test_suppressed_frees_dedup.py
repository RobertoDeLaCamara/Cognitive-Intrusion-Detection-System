"""A suppressed alert gives its dedup slot back (cnds-red-team killchain-01 finding).

The first port_scan-tagged flow from the attacker was a blackbox probe to :3001 that
suppression rule #8 drops. It took the (src, label, rules) dedup slot, so the real
scan flows right behind it were folded away and nothing was stored.
"""

import time
from datetime import timedelta
from unittest.mock import MagicMock, patch

import numpy as np
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import src.pipeline as pipeline
from src.api.models import Alert, Base, SuppressionRule
from src.dedup import alert_dedup_key
from src.ensemble.scorer import EngineScores, EnsembleResult
from src.features.flow_extractor import FlowRecord
from src.timeutils import utcnow

ATTACKER, TARGET = "192.168.1.190", "192.168.1.189"


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as s:  # like rule #8: the attacker's probes to :3001 are known
        s.add(SuppressionRule(src_ip=ATTACKER, dst_ip=TARGET, dst_port=3001,
                              expires_at=utcnow() + timedelta(hours=1)))
        s.commit()
    pipeline._dedup_cache.clear()
    pipeline._suppress_cache, pipeline._suppress_ts = [], 0.0
    yield factory
    pipeline._dedup_cache.clear()
    pipeline._suppress_cache, pipeline._suppress_ts = [], 0.0


def _flow_through_pipeline(factory, dport, sport):
    """Score one port_scan-tagged flow and run whatever it queues through the real writer."""
    sup = MagicMock(is_available=True, spec=["is_available", "predict"])
    sup.predict.return_value = ("Benign", 0.99)
    off = MagicMock(is_available=False)
    rules = MagicMock()
    rules.evaluate.return_value = (1.0, ["port_scan"])
    ens = MagicMock()
    ens.score.return_value = EnsembleResult(score=1.0, is_anomaly=True, engine_scores=EngineScores(),
                                            active_engines=["rules"], calibrated_score=1.0)
    queued = []
    with patch.object(pipeline, "TRUSTED_OUTBOUND", {}), patch.object(pipeline, "DEDUP_WINDOW_SECS", 300), \
         patch.object(pipeline, "supervised", sup), patch.object(pipeline, "iforest", off), \
         patch.object(pipeline, "lstm", off), patch.object(pipeline, "baseline_engine", off), \
         patch.object(pipeline, "rules", rules), patch.object(pipeline, "ensemble", ens), \
         patch.object(pipeline, "_start_writer"), \
         patch.object(pipeline._alert_queue, "put_nowait", side_effect=queued.append):
        pipeline.on_flow_complete(FlowRecord(key=(ATTACKER, TARGET, sport, dport, 6)),
                                  np.zeros(76, dtype=np.float32), None, [])
    with patch.object(pipeline, "_SessionLocal", factory):
        for item in queued:
            pipeline._write_alert(item)


def _stored_ports(factory):
    with factory() as s:
        return sorted(a.dst_port for a in s.query(Alert).all())


def test_real_scan_behind_a_suppressed_probe_is_stored(db):
    _flow_through_pipeline(db, dport=3001, sport=40000)  # suppressed probe
    _flow_through_pipeline(db, dport=80, sport=40001)    # real scan flow
    assert _stored_ports(db) == [80]


def test_rest_of_the_scan_still_folds_into_one_alert(db):
    _flow_through_pipeline(db, dport=3001, sport=40000)
    for i, port in enumerate((80, 443, 8080, 21)):
        _flow_through_pipeline(db, dport=port, sport=40001 + i)
    assert _stored_ports(db) == [80]


def test_release_keeps_a_slot_taken_by_a_newer_alert():
    key = alert_dedup_key(ATTACKER, "Benign", ["port_scan"])
    pipeline._dedup_cache.clear()
    try:
        newer = time.time()
        pipeline._dedup_cache[key] = newer
        pipeline._release_dedup(key, newer - 5)  # stale stamp from an older, suppressed alert
        assert pipeline._dedup_cache[key] == newer
        pipeline._release_dedup(key, newer)
        assert key not in pipeline._dedup_cache
    finally:
        pipeline._dedup_cache.clear()


def test_release_without_stamp_is_a_no_op():
    pipeline._release_dedup(("a", "b", ()), None)
