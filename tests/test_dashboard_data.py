"""Pure helpers behind the dashboard overview (filtering, KPIs, trends)."""

import pandas as pd

from dashboard import data

NOW = pd.Timestamp("2026-10-22T12:00:00", tz="UTC")


def alert(id, minutes_ago=5, **kw):
    base = {
        "id": id,
        "timestamp": (NOW - pd.Timedelta(minutes=minutes_ago)).isoformat(),
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 4444, "dst_port": 22,
        "attack_type": "SSH-Patator", "severity": "high", "ensemble_score": 0.9,
        "engine_scores": {"supervised": 0.9, "rules": 0.4, "iforest": None},
        "triggered_rules": ["ssh_bruteforce"], "acknowledged": False,
        "mitre_techniques": [{"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}],
        "src_geo": {"country": "Spain"}, "source": "detector",
    }
    base.update(kw)
    return base


def test_empty_input_gives_empty_frame_with_columns():
    df = data.alerts_to_frame(None)
    assert df.empty and list(df.columns) == data.FRAME_COLUMNS


def test_frame_derives_display_columns():
    row = data.alerts_to_frame([alert(1)]).iloc[0]
    assert row["flow"] == "10.0.0.1:4444 → 10.0.0.2:22"
    assert row["top_engine"] == "supervised"
    assert row["mitre"] == "T1110" and row["tactics"] == "Credential Access"
    assert row["country"] == "Spain" and row["rules"] == "ssh_bruteforce"


def test_frame_tolerates_missing_optional_fields():
    row = data.alerts_to_frame([{"id": 1, "timestamp": NOW.isoformat(), "src_ip": "1.1.1.1"}]).iloc[0]
    assert row["flow"] == "1.1.1.1 → ?" and row["severity"] == "low" and row["top_engine"] == ""


def test_filters_combine():
    df = data.alerts_to_frame([
        alert(1, severity="critical"),
        alert(2, severity="low", acknowledged=True, src_ip="9.9.9.9"),
        alert(3, minutes_ago=60 * 30, severity="critical"),
    ])
    out = data.apply_filters(df, severities=["critical"], status="Unacknowledged", hours=24, now=NOW)
    assert list(out["id"]) == [1]
    assert list(data.apply_filters(df, text="9.9.9").id) == [2]
    assert list(data.apply_filters(df, text="t1110").id) == [1, 2, 3]
    assert list(data.apply_filters(df, status="Acknowledged").id) == [2]


def test_kpis_compare_with_previous_24h():
    df = data.alerts_to_frame([
        alert(1), alert(2, severity="low"),
        alert(3, minutes_ago=60 * 30), alert(4, minutes_ago=60 * 31), alert(5, minutes_ago=60 * 32),
    ])
    k = data.kpis(df, now=NOW)
    assert (k["last_24h"], k["last_24h_delta"]) == (2, -1)
    assert k["crit_high"] == 4 and k["unacknowledged"] == 5 and k["unique_sources"] == 1


def test_top_values_splits_joined_cells():
    df = data.alerts_to_frame([alert(1, triggered_rules=["a", "b"]), alert(2, triggered_rules=["a"])])
    assert data.top_values(df, "rules", split=True).to_dict() == {"a": 2, "b": 1}


def test_relative_time():
    assert data.relative_time(NOW - pd.Timedelta(seconds=42), NOW) == "42s ago"
    assert data.relative_time(NOW - pd.Timedelta(hours=3), NOW) == "3h ago"
    assert data.relative_time(None, NOW) == ""


def test_trends_frame_fills_missing_severities():
    df = data.trends_frame({"data": {"2026-10-22T10:00:00Z": {"total": 2, "by_severity": {"high": 2}}}})
    assert list(df.columns) == data.SEVERITIES and df.iloc[0]["high"] == 2 and df.iloc[0]["low"] == 0
    assert data.trends_frame(None).empty


def _geo_alert(ip, geo=None):
    return {"src_ip": ip, "src_geo": geo}


def test_geo_status_no_alerts():
    assert data.geo_status([])[0] == "no_alerts"


def test_geo_status_private_only():
    kind, n = data.geo_status([_geo_alert("192.168.1.189"), _geo_alert("224.0.0.251"), _geo_alert("10.0.0.2")])
    assert kind == "private_only" and n == {"total": 3, "public": 0, "located": 0}


def test_geo_status_public_without_location_means_geoip_off():
    kind, n = data.geo_status([_geo_alert("8.8.8.8"), _geo_alert("192.168.1.5")])
    assert kind == "no_geoip" and n["public"] == 1


def test_geo_status_ok_when_something_is_located():
    kind, n = data.geo_status([_geo_alert("8.8.8.8", {"country": "US", "lat": 37.4, "lon": -122.0})])
    assert kind == "ok" and n["located"] == 1


def test_geo_status_bad_ip_is_not_public():
    assert data.geo_status([_geo_alert("not-an-ip")])[0] == "private_only"


# ── logwatch alerts (cnds#58) ────────────────────────────────────────────────

def log_alert(id, rule="gitea_login_bruteforce", src_ip="203.0.113.7", **kw):
    return alert(id, src_ip=src_ip, dst_ip=None, src_port=None, dst_port=None, source="logwatch",
                 attack_type="Gitea login brute force", engine_scores={"logwatch": 0.8},
                 triggered_rules=[rule], mitre_techniques=[], **kw)


def test_log_alert_flow_names_the_service_instead_of_a_destination():
    df = data.alerts_to_frame([log_alert(1), alert(2)])
    assert df.loc[0, "flow"] == "203.0.113.7 → gitea (logs)"
    assert df.loc[1, "flow"] == "10.0.0.1:4444 → 10.0.0.2:22"


def test_log_service_from_rule_name_and_from_health_alerts():
    assert data.log_service(log_alert(1)) == "gitea"
    assert data.log_service(log_alert(2, rule="logwatch_source_silent", src_ip="gitea")) == "gitea"
    assert data.log_service(log_alert(3, rule="norule")) == "norule"
    assert data.log_service({"source": "logwatch"}) == ""


def test_logs_only_filter_keeps_logwatch_alerts():
    df = data.alerts_to_frame([log_alert(1), alert(2), alert(3, source="api")])
    assert list(data.apply_filters(df, logs_only=True)["id"]) == [1]
    assert len(data.apply_filters(df)) == 3


def test_log_explore_url_fills_placeholders_and_keeps_other_braces():
    a = log_alert(1, src_ip="2001:db8::1")
    ts_ms = int(pd.Timestamp(a["timestamp"]).timestamp() * 1000)
    template = 'https://g/explore?left={"expr":"{container=\\"x\\"} |= `{ip}`"}&svc={service}&from={from_ms}&to={to_ms}'
    url = data.log_explore_url(a, template)
    assert "`2001%3Adb8%3A%3A1`" in url and "svc=gitea" in url
    assert f"from={ts_ms - 15 * 60_000}" in url and f"to={ts_ms + 15 * 60_000}" in url
    assert '{"expr":"{container=\\"x\\"}' in url                          # non-placeholder braces untouched
    assert data.log_explore_url(a, "") == ""
    assert data.log_explore_url({**a, "timestamp": None}, template) == ""
