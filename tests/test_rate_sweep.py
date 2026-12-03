"""scripts/rate_sweep.py drives the live trackers; pin the shape of its curve."""

import importlib.util
import pathlib
import random

_PATH = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "rate_sweep.py"
_spec = importlib.util.spec_from_file_location("rate_sweep", _PATH)
rate_sweep = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rate_sweep)


def _brute(rate, kind="fixed"):
    return rate_sweep.sweep_brute_force(rate, sources=3, duration_s=600, rng=random.Random(1), kind=kind)


def test_fixed_rate_brute_force_is_a_step_at_the_threshold():
    assert _brute(12)["p_source_flagged"] == 0.0
    assert _brute(20)["p_source_flagged"] == 1.0


def test_poisson_bursts_trip_below_the_mean_threshold():
    # mean 10/min, threshold 15/min: bursts still cross a 60 s window
    res = rate_sweep.sweep_brute_force(10, sources=10, duration_s=1800,
                                       rng=random.Random(3), kind="poisson")
    assert res["p_source_flagged"] > 0.5
    assert 0 < res["flows_tagged"] < 1


def test_dns_and_port_scan_steps():
    rng = random.Random(1)
    assert rate_sweep.sweep_dns_burst(2, 3, 300, rng, "fixed")["p_source_flagged"] == 0.0
    assert rate_sweep.sweep_dns_burst(5, 3, 300, rng, "fixed")["p_source_flagged"] == 1.0
    assert rate_sweep.sweep_port_scan(14, 3, 300, rng, "fixed", 15)["p_source_flagged"] == 0.0
    assert rate_sweep.sweep_port_scan(15, 3, 300, rng, "fixed", 15)["p_source_flagged"] == 1.0


def test_cli_markdown_and_csv(tmp_path, capsys):
    out = tmp_path / "s.csv"
    assert rate_sweep.main(["--rule", "brute_force", "--rates", "1,20", "--sources", "2",
                            "--hours", "0.1", "--arrivals", "fixed", "--csv", str(out)]) == 0
    text = capsys.readouterr().out
    assert "### brute_force" in text and "| 20 | 1.000 |" in text
    assert out.read_text().splitlines()[0].startswith("rule,rate,unit,p_source_flagged")
