"""The dedup key includes the triggered rules (cnds-red-team killchain-01 finding)."""

from unittest.mock import MagicMock, patch

import numpy as np
import pytest

from src.dedup import alert_dedup_key
from src.ensemble.scorer import EngineScores, EnsembleResult
from src.features.flow_extractor import FlowRecord


def test_key_is_order_and_duplicate_insensitive():
    assert alert_dedup_key("a", "Benign", ["b", "a", "a"]) == alert_dedup_key("a", "Benign", ["a", "b"])


def test_missing_label_and_rules():
    assert alert_dedup_key("a", None, None) == ("a", "unknown", ())


def test_different_rules_give_different_keys():
    assert alert_dedup_key("a", "Benign", ["port_scan"]) != alert_dedup_key("a", "Benign", ["brute_force"])


@pytest.fixture(autouse=True)
def _clean_dedup():
    import src.pipeline as pipeline
    pipeline._dedup_cache.clear()
    yield
    pipeline._dedup_cache.clear()


def _run_flows(rule_sets, label="Benign"):
    """Feed one flow per rule set from the same source; return how many were persisted."""
    import src.pipeline as pipeline
    sup = MagicMock(is_available=True, spec=["is_available", "predict"])
    sup.predict.return_value = (label, 0.99)
    off = MagicMock(is_available=False)
    rules = MagicMock()
    ens = MagicMock()
    ens.score.return_value = EnsembleResult(score=1.0, is_anomaly=True, engine_scores=EngineScores(),
                                            active_engines=["rules"], calibrated_score=1.0)
    with patch.object(pipeline, "TRUSTED_OUTBOUND", {}), patch.object(pipeline, "DEDUP_WINDOW_SECS", 300), \
         patch.object(pipeline, "supervised", sup), patch.object(pipeline, "iforest", off), \
         patch.object(pipeline, "lstm", off), patch.object(pipeline, "baseline_engine", off), \
         patch.object(pipeline, "rules", rules), patch.object(pipeline, "ensemble", ens), \
         patch.object(pipeline, "_persist_alert") as persist:
        for i, rs in enumerate(rule_sets):
            rules.evaluate.return_value = (1.0, list(rs))
            flow = FlowRecord(key=("192.168.1.190", "192.168.1.189", 40000 + i, 22, 6))
            pipeline.on_flow_complete(flow, np.zeros(76, dtype=np.float32), None, [])
    return persist.call_count


def test_kill_chain_phases_from_one_source_each_alert():
    phases = [["port_scan"], ["brute_force"], ["payload:log4j"], ["payload:sql_injection"],
              ["dns_burst"], ["syn_scan"]]
    assert _run_flows(phases) == len(phases)


def test_many_flows_of_one_scan_still_fold_into_one_alert():
    assert _run_flows([["port_scan"]] * 50) == 1


def test_ml_only_alerts_keep_folding_per_label():
    assert _run_flows([[]] * 5, label="Exploits") == 1
