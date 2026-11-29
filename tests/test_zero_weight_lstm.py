"""A zero-weight LSTM is not run, so its raw score never reaches alerts or the dashboard.

The shipped demo LSTM (scripts/generate_demo_models.py, trained on random data)
saturates at 1.0 on real traffic. Deployments that set WEIGHT_LSTM=0 got a
harmless but misleading lstm=1.0 on every alert, and the dashboard's
"top engine" picked it.
"""

from unittest.mock import MagicMock, patch

import numpy as np
import pytest

from src.ensemble.scorer import EngineScores, EnsembleScorer
from src.features.flow_extractor import FlowRecord


@pytest.fixture
def scorer():
    return EnsembleScorer()


def test_has_weight_true_for_default_lstm_weight(scorer):
    assert scorer.has_weight("lstm") is (EnsembleScorer._BASE_WEIGHTS["lstm"] > 0)


def test_has_weight_false_when_base_weight_is_zero(scorer, monkeypatch):
    monkeypatch.setitem(scorer._BASE_WEIGHTS, "lstm", 0.0)
    assert scorer.has_weight("lstm") is False


def test_attack_type_override_keeps_zero_weight_engine(scorer, monkeypatch):
    from src.ensemble import scorer as scorer_mod
    monkeypatch.setitem(scorer._BASE_WEIGHTS, "lstm", 0.0)
    monkeypatch.setitem(scorer_mod.ATTACK_TYPE_WEIGHTS, "DoS", {"lstm": 0.2})
    assert scorer.has_weight("lstm") is True


def test_unknown_engine_has_no_weight(scorer):
    assert scorer.has_weight("nope") is False


def _host_scores(has_weight: bool):
    import src.pipeline as pipeline
    lstm = MagicMock(is_available=True)
    lstm.anomaly_score.return_value = 1.0
    ens = MagicMock()
    ens.has_weight.side_effect = lambda e: has_weight if e == "lstm" else True
    off = MagicMock(is_available=False)
    scores = EngineScores()
    with patch.object(pipeline, "lstm", lstm), patch.object(pipeline, "ensemble", ens), \
         patch.object(pipeline, "iforest", off), patch.object(pipeline, "baseline_engine", off), \
         patch.object(pipeline, "_baseline_collector", None):
        pipeline._score_host_engines(scores, FlowRecord(key=("10.0.0.5", "1.1.1.1", 40000, 22, 6)),
                                     np.zeros(18, dtype=np.float32))
    return scores, lstm


def test_pipeline_skips_zero_weight_lstm():
    scores, lstm = _host_scores(has_weight=False)
    assert scores.lstm is None
    lstm.update.assert_not_called()
    lstm.anomaly_score.assert_not_called()


def test_pipeline_runs_weighted_lstm():
    scores, lstm = _host_scores(has_weight=True)
    assert scores.lstm == 1.0
    lstm.update.assert_called_once()


def test_skipped_lstm_is_omitted_from_ensemble_and_top_engine(scorer, monkeypatch):
    """With lstm None the scorer leaves it out of active_engines; the dashboard ignores it."""
    from dashboard.data import top_engine
    monkeypatch.setitem(scorer._BASE_WEIGHTS, "lstm", 0.0)
    result = scorer.score(EngineScores(supervised=0.6, isolation_forest=0.5, rules=0.0, baseline=0.9))
    assert "lstm" not in result.active_engines
    assert top_engine({"supervised": 0.6, "rules": 0.0, "baseline": 0.9}) != "lstm"
