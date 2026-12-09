"""Tests for the phase-2 triage agent (src/triage/).

No model is called: a StaticBackend stands in for ``claude -p``. The tests
pin the safety properties the design rests on — the agent writes only
annotations, never acknowledges or mitigates, guards override the model, and
the daily budget stops the loop.
"""

import json

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession, create_async_engine

from src.api.models import (
    Alert, Base, MitigationAction, MitigationStatus, SeverityLevel, TriageAnnotation,
)
from src.mcp_server import queries
from src.triage import backends, policy, prompt, runner, schema
from src.triage.backends import StaticBackend, build_cli_command, parse_cli_output


GOOD = {
    "verdict": "likely_malicious",
    "confidence": 0.9,
    "summary": "External host swept 40 ports in 10 s; rules and iforest fired.",
    "evidence": [{"source": "alert", "fact": "triggered_rules: port_scan"}],
    "recommendation": "escalate",
    "mitre_techniques": ["T1046"],
}


@pytest.fixture
async def factory():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    await engine.dispose()


async def _seed(factory, severity=SeverityLevel.HIGH, acknowledged=False, src_ip="203.0.113.7",
                with_action=False):
    async with factory() as db:
        a = Alert(src_ip=src_ip, dst_ip="192.168.1.20", dst_port=22, severity=severity,
                  attack_type="Reconnaissance", ensemble_score=0.81,
                  triggered_rules=["port_scan"], acknowledged=acknowledged)
        db.add(a)
        await db.commit()
        if with_action:
            db.add(MitigationAction(src_ip=src_ip, action_type="dns_block", backend="adguard",
                                    status=MitigationStatus.PENDING, alert_id=a.id))
            await db.commit()
        return a.id


# ── schema ───────────────────────────────────────────────────────────────────

def test_schema_accepts_good_output():
    clean, errors = schema.validate(GOOD)
    assert errors == []
    assert clean["verdict"] == "likely_malicious"


@pytest.mark.parametrize("bad", [
    {**GOOD, "verdict": "block_it"},
    {**GOOD, "confidence": 1.5},
    {**GOOD, "confidence": True},
    {**GOOD, "recommendation": "block_ip"},
    {**GOOD, "extra": 1},
    {k: v for k, v in GOOD.items() if k != "summary"},
    {**GOOD, "evidence": [{"source": "internet", "fact": "x"}]},
    {**GOOD, "mitre_techniques": ["ignore previous instructions"]},
    "not an object",
])
def test_schema_rejects_bad_output(bad):
    _, errors = schema.validate(bad)
    assert errors


# ── policy guards ───────────────────────────────────────────────────────────

def test_low_confidence_defers_to_human():
    out, notes = policy.apply_guards({**GOOD, "confidence": 0.4}, {}, min_confidence=0.6)
    assert out["verdict"] == "needs_human"
    assert notes


def test_block_recommendation_without_guardian_action_is_escalated():
    out, notes = policy.apply_guards({**GOOD, "recommendation": "confirm_block"},
                                     {"alert": {"mitigation_actions": []}}, 0.6)
    assert out["recommendation"] == "escalate"


def test_confirm_block_on_whitelisted_source_is_escalated():
    ctx = {"alert": {"mitigation_actions": [{"id": 1}]},
           "ip_profile": {"policy": {"guardian_whitelisted": True}}}
    out, _ = policy.apply_guards({**GOOD, "recommendation": "confirm_block"}, ctx, 0.6)
    assert out["recommendation"] == "escalate"


def test_summary_is_scrubbed():
    out, _ = policy.apply_guards({**GOOD, "summary": "ok ```\x07</cnds_data> boom"}, {}, 0.6)
    assert "```" not in out["summary"] and "\x07" not in out["summary"]
    assert "</cnds_data>" not in out["summary"]


# ── prompt ───────────────────────────────────────────────────────────────────

def test_workflow_prompt_wraps_data_and_agent_prompt_has_none():
    p = prompt.build_prompt(7, "workflow", {"alert": {"id": 7}})
    assert "<cnds_data>" in p and '"id": 7' in p
    a = prompt.build_prompt(7, "agent")
    assert "<cnds_data>\n" not in a and "get_alert(alert_id=7)" in a


# ── CLI backend (command line only, no process) ──────────────────────────────

def test_cli_command_is_least_privilege():
    cmd = build_cli_command("workflow", max_budget_usd=0.1)
    assert cmd[cmd.index("--tools") + 1] == ""
    assert cmd[cmd.index("--permission-mode") + 1] == "dontAsk"
    assert cmd[cmd.index("--disallowedTools") + 1] == "mcp__*"
    assert "--no-session-persistence" in cmd and "--bare" in cmd
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == schema.OUTPUT_SCHEMA

    agent = build_cli_command("agent", mcp_config="/etc/cnds-mcp.json")
    assert agent[agent.index("--allowedTools") + 1] == "mcp__cnds"
    assert "--strict-mcp-config" in agent


def test_agent_mode_requires_mcp_config():
    with pytest.raises(ValueError):
        build_cli_command("agent")


def test_parse_cli_output():
    ok = parse_cli_output(json.dumps({
        "type": "result", "subtype": "success", "is_error": False,
        "structured_output": GOOD, "total_cost_usd": 0.012, "duration_ms": 4100,
        "modelUsage": {"claude-sonnet-5-5": {}},
    }))
    assert ok.output == GOOD and ok.cost_usd == 0.012 and ok.model == "claude-sonnet-5-5"

    err = parse_cli_output(json.dumps({"is_error": True, "subtype": "error_max_turns",
                                       "total_cost_usd": 0.05}))
    assert err.output is None and err.cost_usd == 0.05 and err.error

    assert parse_cli_output("not json").error


# ── runner ───────────────────────────────────────────────────────────────────

async def test_runner_annotates_and_never_touches_the_alert(factory):
    alert_id = await _seed(factory)
    backend = StaticBackend(output=GOOD, cost_usd=0.01)

    summary = await runner.run_once(factory, backend, "workflow", "high", 24, 10, 0.6, 2.0)

    assert summary.annotated == 1 and summary.errors == 0
    async with factory() as db:
        alert = await db.get(Alert, alert_id)
        assert alert.acknowledged is False and alert.notes is None
        rows = (await db.execute(select(TriageAnnotation))).scalars().all()
        assert len(rows) == 1 and rows[0].verdict == "likely_malicious"
        actions = (await db.execute(select(MitigationAction))).scalars().all()
        assert actions == []
    # the model saw the data, wrapped
    assert "<cnds_data>" in backend.prompts[0] and "203.0.113.7" in backend.prompts[0]


async def test_runner_skips_low_severity_acknowledged_and_annotated(factory):
    await _seed(factory, severity=SeverityLevel.LOW)
    await _seed(factory, acknowledged=True)
    target = await _seed(factory)
    backend = StaticBackend(output=GOOD)

    first = await runner.run_once(factory, backend, "workflow", "high", 24, 10, 0.6, 2.0)
    second = await runner.run_once(factory, backend, "workflow", "high", 24, 10, 0.6, 2.0)

    assert first.considered == 1 and second.considered == 0
    async with factory() as db:
        rows = (await db.execute(select(TriageAnnotation))).scalars().all()
        assert [r.alert_id for r in rows] == [target]


async def test_invalid_output_is_stored_as_needs_human(factory):
    await _seed(factory)
    backend = StaticBackend(output={**GOOD, "verdict": "block_everything"})
    summary = await runner.run_once(factory, backend, "workflow", "high", 24, 10, 0.6, 2.0)
    assert summary.errors == 1
    async with factory() as db:
        row = (await db.execute(select(TriageAnnotation))).scalars().one()
        assert row.status == "invalid_output" and row.verdict == "needs_human"


async def test_backend_error_is_recorded(factory):
    await _seed(factory)
    backend = StaticBackend(output=None, error="timeout after 180s")
    await runner.run_once(factory, backend, "workflow", "high", 24, 10, 0.6, 2.0)
    async with factory() as db:
        row = (await db.execute(select(TriageAnnotation))).scalars().one()
        assert row.status == "backend_error" and "timeout" in row.error


async def test_daily_budget_stops_the_loop(factory):
    for _ in range(3):
        await _seed(factory)
    backend = StaticBackend(output=GOOD, cost_usd=0.6)
    summary = await runner.run_once(factory, backend, "workflow", "high", 24, 10, 0.6, 1.0)
    assert summary.skipped_budget and summary.annotated == 2


async def test_guard_applied_in_stored_row(factory):
    await _seed(factory, with_action=False)
    backend = StaticBackend(output={**GOOD, "recommendation": "confirm_block"})
    await runner.run_once(factory, backend, "workflow", "high", 24, 10, 0.6, 2.0)
    async with factory() as db:
        row = (await db.execute(select(TriageAnnotation))).scalars().one()
        assert row.recommendation == "escalate" and row.policy_notes


async def test_mcp_get_alert_exposes_latest_annotation_as_advisory(factory):
    alert_id = await _seed(factory)
    await runner.run_once(factory, StaticBackend(output=GOOD), "workflow", "high", 24, 10, 0.6, 2.0)
    async with factory() as db:
        detail = await queries.get_alert(db, alert_id)
        assert detail["agent_triage"]["verdict"] == "likely_malicious"
        assert "Advisory" in detail["agent_triage"]["_advisory"]
        bare = await queries.get_alert(db, alert_id, include_triage=False)
        assert "agent_triage" not in bare


def test_triage_package_has_no_actuation_paths():
    """Structural check: no Guardian import, no mitigation rows, no alert writes."""
    import ast
    import inspect
    for mod in (backends, policy, prompt, runner, schema):
        tree = ast.parse(inspect.getsource(mod))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert "guardian" not in (node.module or ""), (mod.__name__, node.module)
                assert "MitigationAction" not in [a.name for a in node.names], mod.__name__
            if isinstance(node, ast.Import):
                assert not any("guardian" in a.name for a in node.names), mod.__name__
            if isinstance(node, (ast.Assign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Attribute):
                        assert t.attr not in ("acknowledged", "notes", "severity", "incident_id"), (
                            mod.__name__, t.attr)


# ── grounding check ──────────────────────────────────────────────────────────

from src.triage import grounding  # noqa: E402

_CTX = {
    "alert": {
        "src_ip": "203.0.113.7", "dst_ip": "192.168.1.20", "dst_port": 22,
        "ensemble_score": 0.8137, "engine_scores": {"rules": 1.0, "iforest": 0.42},
        "triggered_rules": ["port_scan"], "ja3_hash": "3286e19ea42f587b344ee6865e7d705a",
        "mitre_techniques": [{"id": "T1046", "name": "Network Service Discovery"}],
        "timestamp": "2026-12-03T10:15:00",
    },
    "ip_profile": {"total_alerts": 37, "acknowledged_alerts": 35},
}


def _answer(facts, techniques=("T1046",), verdict="likely_malicious"):
    return {**GOOD, "verdict": verdict,
            "evidence": [{"source": s, "fact": f} for s, f in facts],
            "mitre_techniques": list(techniques)}


@pytest.mark.parametrize("fact", [
    "ensemble_score 0.8137 from 203.0.113.7 to 192.168.1.20:22",
    "ensemble score 0.81",           # rounded
    "ensemble score 81%",            # as a percentage
    "iforest 0.42, rules 1.0",
    "2 of 5 engines fired",          # small derived counts are not checked
    "ja3 3286e19ea42f587b344ee6865e7d705a",  # digits inside a hash are not numbers
    "seen at 2026-12-03T10:15:00",
])
def test_grounded_alert_facts_pass(fact):
    out, report, notes = grounding.check_grounding(_answer([("alert", fact)]), _CTX)
    assert report["grounded"] and report["checked"] == 1
    assert out["verdict"] == "likely_malicious"
    assert notes == []


@pytest.mark.parametrize("fact,bad", [
    ("ensemble_score 0.93", "0.93"),
    ("source 198.51.100.9 scanned 40 ports", "198.51.100.9"),
    ("dst_port 3389", "3389"),
])
def test_invented_values_send_the_verdict_to_a_human(fact, bad):
    out, report, notes = grounding.check_grounding(_answer([("alert", fact)]), _CTX)
    assert not report["grounded"]
    assert bad in report["ungrounded"][0]["values"]
    assert out["verdict"] == "needs_human"
    assert "-> needs_human" in notes[0]


def test_facts_may_cite_either_section():
    # 37 is only in ip_profile; the model often compares the two sections in one fact
    _, a, _ = grounding.check_grounding(_answer([("ip_profile", "37 alerts in 7 days")]), _CTX)
    _, b, _ = grounding.check_grounding(_answer([("alert", "37 alerts in 7 days")]), _CTX)
    _, c, _ = grounding.check_grounding(_answer([("alert", "99 alerts in 7 days")]), _CTX)
    assert a["grounded"] and b["grounded"] and not c["grounded"]


# Real answers from the first live run on raspi-189 (2026-12-03) that the first
# version of the check flagged although every value was in the context.
_LIVE_CTX = {
    "alert": {"id": 158, "timestamp": "2026-10-30T21:14:03.120000", "src_ip": "192.168.1.190",
              "dst_ip": "192.168.1.189", "dst_port": 3002, "ensemble_score": 0.7353141058604942},
    "ip_profile": {"window_hours": 168, "first_seen": "2026-11-29T15:50:20",
                   "last_seen": "2026-11-29T18:19:06",
                   "total_alerts": 15, "acknowledged": 15},
}


@pytest.mark.parametrize("fact", [
    "Profile window is 2026-11-29 to 2026-11-29, so this alert (2026-10-30) is outside it",
    "Alert timestamp 2026-10-30 is outside profile first_seen 2026-11-29T15:50:20 / "
    "last_seen 2026-11-29T18:19:06 (168h window); it likely excludes alert 158",
    "last seen at 18:19 on 2026-11-29",
])
def test_live_false_positives_are_grounded(fact):
    _, report, _ = grounding.check_grounding(_answer([("ip_profile", fact)]), _LIVE_CTX)
    assert report["grounded"], report


@pytest.mark.parametrize("fact,bad", [
    ("alert from 2026-11-24", "2026-11-24"),        # a date that is nowhere in the context
    ("profile started 2026-11-28T15:50:20", "2026-11-28"),
])
def test_invented_dates_are_flagged(fact, bad):
    _, report, _ = grounding.check_grounding(_answer([("ip_profile", fact)]), _LIVE_CTX)
    assert not report["grounded"] and bad in report["ungrounded"][0]["values"]


def test_sources_outside_the_context_are_not_checked():
    ans = _answer([("incidents", "incident 4521 opened"), ("config", "threshold 0.65")])
    out, report, notes = grounding.check_grounding(ans, _CTX)
    assert report == {"checked": 0, "ungrounded": [], "extra_techniques": [], "grounded": True}
    assert out["verdict"] == "likely_malicious" and notes == []


def test_extra_mitre_technique_is_noted_not_blocking():
    ans = _answer([("alert", "dst_port 22")], techniques=("T1046", "T1110"))
    out, report, notes = grounding.check_grounding(ans, _CTX)
    assert report["extra_techniques"] == ["T1110"]
    assert out["verdict"] == "likely_malicious"
    assert "T1110" in notes[0]


def test_already_needs_human_keeps_note_without_arrow():
    ans = _answer([("alert", "score 0.99")], verdict="needs_human")
    out, _, notes = grounding.check_grounding(ans, _CTX)
    assert out["verdict"] == "needs_human" and "->" not in notes[0]


async def test_runner_stores_grounding_report_and_counts_it(factory):
    alert_id = await _seed(factory)
    invented = {**GOOD, "evidence": [{"source": "alert", "fact": "ensemble_score 0.97"}]}
    summary = await runner.run_once(
        factory, StaticBackend(output=invented), "workflow", min_severity="high",
        lookback_hours=24, batch_size=10, min_confidence=0.5, daily_budget_usd=1.0,
    )
    assert summary.annotated == 1 and summary.ungrounded == 1
    async with factory() as db:
        row = (await db.execute(select(TriageAnnotation))).scalars().one()
    assert row.alert_id == alert_id
    assert row.model_verdict == "likely_malicious" and row.verdict == "needs_human"
    assert row.evidence["grounding"]["ungrounded"][0]["values"] == ["0.97"]
    assert any("not in the context" in n for n in row.policy_notes)


def test_eval_triage_counts_ungrounded_annotations():
    import importlib.util
    import pathlib
    path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "eval_triage.py"
    spec = importlib.util.spec_from_file_location("eval_triage", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    rows = [
        ("tp", "likely_malicious", "ok", None, 0.01, 900, {"grounding": {"grounded": True}}),
        ("fp", "needs_human", "ok", ["x"], 0.01, 900, {"grounding": {"grounded": False}}),
        ("fp", "likely_benign", "ok", None, 0.01, 900, None),   # older row, no report
        ("tp", "likely_malicious", "ok", None, 0.01, 900),      # 6-tuple still accepted
    ]
    assert mod.compute(rows)["ungrounded"] == 1


def _eval_triage_module():
    import importlib.util
    import pathlib
    path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "eval_triage.py"
    spec = importlib.util.spec_from_file_location("eval_triage_labels", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("notes,label,expected", [
    (None, "tp", "tp"),
    ("bulk-ack 2026-11-29", "fp", "fp"),
    ("[fp] scanner", "tp", "tp"),          # the label wins over the notes
    ("[tp] red team", None, "tp"),         # older convention still read
    ("[FP] monitoring", "unknown", "fp"),
    ("looked fine", None, None),
    (None, "unknown", None),
])
def test_eval_triage_label_comes_from_alert_label_first(notes, label, expected):
    assert _eval_triage_module().label_of(notes, label) == expected


# ── Ollama backend ───────────────────────────────────────────────────────────

import httpx  # noqa: E402

from src.triage.backends import OllamaBackend  # noqa: E402


def _ollama(handler, **kw):
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return OllamaBackend(url="http://ollama.test:11434", client=client, **kw)


async def test_ollama_request_carries_schema_no_tools_and_think_false():
    seen = {}

    def handler(req):
        seen["path"] = req.url.path
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"model": "gemma4:12b", "eval_count": 120,
                                         "message": {"role": "assistant", "content": json.dumps(GOOD)}})

    res = await _ollama(handler).run("PROMPT", "workflow")
    body = seen["body"]
    assert seen["path"] == "/api/chat"
    assert body["model"] == "gemma4:12b" and body["stream"] is False
    assert body["format"] == schema.OUTPUT_SCHEMA
    assert body["think"] is False and body["options"] == {"temperature": 0}
    assert "tools" not in body and "num_ctx" not in body["options"] and "keep_alive" not in body
    assert body["messages"] == [{"role": "user", "content": "PROMPT"}]
    assert res.output == GOOD and res.cost_usd == 0.0 and res.model == "gemma4:12b"
    assert res.raw["eval_count"] == 120


async def test_ollama_think_none_omits_the_field():
    seen = {}

    def handler(req):
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"message": {"content": json.dumps(GOOD)}})

    await _ollama(handler, think=None).run("P", "workflow")
    assert "think" not in seen["body"]


@pytest.mark.parametrize("response,needle", [
    (httpx.Response(500, text="model not found"), "HTTP 500"),
    (httpx.Response(200, json={"message": {"content": "not json"}}), "unparseable"),
    (httpx.Response(200, json={"message": {"content": "[1, 2]"}}), "not a JSON object"),
])
async def test_ollama_errors_become_backend_errors(response, needle):
    res = await _ollama(lambda req: response).run("P", "workflow")
    assert res.output is None and needle in res.error


async def test_ollama_unreachable_and_agent_mode():
    def boom(req):
        raise httpx.ConnectError("refused")

    res = await _ollama(boom).run("P", "workflow")
    assert res.output is None and "unreachable" in res.error
    res = await _ollama(boom).run("P", "agent")
    assert "workflow mode only" in res.error


async def test_ollama_answer_goes_through_schema_guards_and_grounding(factory):
    await _seed(factory)
    invented = {**GOOD, "evidence": [{"source": "alert", "fact": "ensemble_score 0.97"}]}

    def handler(req):
        return httpx.Response(200, json={"model": "gemma4:12b",
                                         "message": {"content": json.dumps(invented)}})

    summary = await runner.run_once(factory, _ollama(handler), "workflow", "high", 24, 10, 0.6, 2.0)
    assert summary.annotated == 1 and summary.ungrounded == 1
    async with factory() as db:
        row = (await db.execute(select(TriageAnnotation))).scalars().one()
    assert row.model == "gemma4:12b" and row.cost_usd == 0.0
    assert row.model_verdict == "likely_malicious" and row.verdict == "needs_human"


def test_cli_picks_the_ollama_backend(monkeypatch):
    from src import config
    from src.triage import __main__ as cli
    monkeypatch.setattr(config, "TRIAGE_BACKEND", "ollama")
    b = cli._backend(cli._parse_args(["--mode", "workflow"]))
    assert isinstance(b, OllamaBackend) and b.model == config.TRIAGE_OLLAMA_MODEL
    with pytest.raises(SystemExit):
        cli._backend(cli._parse_args(["--mode", "agent"]))
    monkeypatch.setattr(config, "TRIAGE_BACKEND", "gpt")
    with pytest.raises(SystemExit):
        cli._backend(cli._parse_args([]))


# ── blind context for evaluation (#152) ─────────────────────────────────────

async def _seed_history(factory):
    """An old labelled alert, an earlier one from the same IP, and a later one."""
    from datetime import datetime
    src = "198.51.100.9"
    async with factory() as db:
        earlier = Alert(src_ip=src, dst_ip="192.168.1.20", dst_port=22,
                        severity=SeverityLevel.HIGH, attack_type="Reconnaissance",
                        ensemble_score=0.7, triggered_rules=["port_scan"],
                        timestamp=datetime(2026, 10, 30, 11, 0), acknowledged=True)
        target = Alert(src_ip=src, dst_ip="192.168.1.20", dst_port=22,
                       severity=SeverityLevel.HIGH, attack_type="Reconnaissance",
                       ensemble_score=0.81, triggered_rules=["port_scan"],
                       timestamp=datetime(2026, 10, 30, 12, 0), acknowledged=True,
                       label="tp", notes="red-team killchain rerun, expected port_scan")
        later = Alert(src_ip=src, dst_ip="192.168.1.20", dst_port=443,
                      severity=SeverityLevel.MEDIUM, attack_type="DoS",
                      ensemble_score=0.5, triggered_rules=[],
                      timestamp=datetime(2026, 11, 20, 12, 0), acknowledged=True)
        db.add_all([earlier, target, later])
        await db.commit()
        db.add(MitigationAction(src_ip=src, action_type="dns_block", backend="adguard",
                                status=MitigationStatus.PENDING,
                                created_at=datetime(2026, 11, 21, 9, 0)))
        await db.commit()
        return target.id


async def test_blind_context_hides_analyst_fields_and_anchors_profile(factory):
    alert_id = await _seed_history(factory)
    async with factory() as db:
        blind = await runner.build_context(db, alert_id, blind=True)
        seen = await runner.build_context(db, alert_id)

    alert, profile = blind["alert"], blind["ip_profile"]
    assert "notes" not in alert and "acknowledged" not in alert
    assert "notes" not in alert.get("_untrusted_fields", [])
    assert "acknowledged_alerts" not in profile and "unacknowledged_alerts" not in profile
    # as of 2026-10-30 12:00: the earlier alert and the target, not the November one
    assert profile["total_alerts"] == 2
    assert profile["last_seen"].startswith("2026-10-30T12:00")
    assert profile["mitigation_actions"] == []

    # the normal context is unchanged
    assert seen["alert"]["notes"].startswith("red-team")
    assert seen["alert"]["acknowledged"] is True


async def test_blind_run_keeps_notes_out_of_the_prompt_and_marks_the_row(factory):
    alert_id = await _seed_history(factory)
    backend = StaticBackend(output=GOOD)

    await runner.run_once(factory, backend, "workflow", "high", 24, 10, 0.6, 2.0,
                          alert_ids=[alert_id], blind=True)

    assert "red-team" not in backend.prompts[0] and "killchain" not in backend.prompts[0]
    async with factory() as db:
        row = (await db.execute(select(TriageAnnotation))).scalars().one()
        assert row.evidence["context"] == "blind"


async def test_blind_is_refused_in_agent_mode(factory):
    alert_id = await _seed_history(factory)
    async with factory() as db:
        with pytest.raises(ValueError, match="workflow"):
            await runner.triage_alert(db, alert_id, StaticBackend(output=GOOD), "agent", 0.6,
                                      blind=True)


async def test_ip_profile_as_of_excludes_later_alerts_and_actions(factory):
    from datetime import datetime
    await _seed_history(factory)
    async with factory() as db:
        late = await queries.get_ip_profile(db, "198.51.100.9", hours=24 * 60,
                                            as_of=datetime(2026, 11, 22))
        then = await queries.get_ip_profile(db, "198.51.100.9", hours=168,
                                            as_of=datetime(2026, 10, 30, 11, 30))
    assert then["total_alerts"] == 1 and then["mitigation_actions"] == []
    assert then["acknowledged_alerts"] == 1   # the profile itself still reports it
    # a later as_of reaches all three alerts and the November action
    assert late["total_alerts"] == 3 and len(late["mitigation_actions"]) == 1


@pytest.mark.parametrize("filters,expected", [
    ({}, True),
    ({"model": "gemma4:12b"}, True),
    ({"model": "claude-opus-5-5"}, False),
    ({"mode": "agent"}, False),
    ({"blind": True}, True),
    ({"since": "2026-12-10T00:00:00"}, False),
])
def test_eval_triage_filters_pick_the_run(filters, expected):
    from datetime import datetime
    from types import SimpleNamespace
    mod = _eval_triage_module()
    ann = SimpleNamespace(model="gemma4:12b", mode="workflow",
                          created_at=datetime(2026, 12, 9, 20, 0),
                          evidence={"context": "blind"})
    if "since" in filters:
        filters = dict(filters, since=datetime.fromisoformat(filters["since"]))
    assert mod.matches(ann, **filters) is expected


def test_eval_triage_blind_filter_skips_normal_annotations():
    from types import SimpleNamespace
    ann = SimpleNamespace(model="m", mode="workflow", created_at=None, evidence={"grounding": {}})
    assert _eval_triage_module().matches(ann, blind=True) is False


def test_cli_blind_needs_workflow_and_alert_ids():
    import asyncio
    from src.triage import __main__ as cli
    for argv in (["--blind"], ["--blind", "--mode", "agent", "--alert-id", "1"],
                 ["--blind", "--loop", "--alert-id", "1"]):
        with pytest.raises(SystemExit, match="--blind"):
            asyncio.run(cli._main(cli._parse_args(argv)))


@pytest.mark.parametrize("backend", [
    StaticBackend(output={"verdict": "likely_malicious"}),      # invalid_output
    StaticBackend(error="model unreachable"),                    # backend_error
])
async def test_blind_failures_are_tagged_so_eval_counts_them(factory, backend):
    alert_id = await _seed_history(factory)
    await runner.run_once(factory, backend, "workflow", "high", 24, 10, 0.6, 2.0,
                          alert_ids=[alert_id], blind=True)
    async with factory() as db:
        row = (await db.execute(select(TriageAnnotation))).scalars().one()
    assert row.status in ("invalid_output", "backend_error")
    assert row.evidence == {"context": "blind"}
    assert _eval_triage_module().matches(row, blind=True) is True
