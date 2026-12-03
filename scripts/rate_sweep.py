#!/usr/bin/env python3
"""False-positive rate of the host-level rules against benign traffic, by rate.

The ``port_scan``, ``brute_force`` and ``dns_burst`` rules count distinct values
in a sliding window, so whether benign automation trips them depends on its
rate and on how bursty it is, not on any feature an engine learns. This script
measures that with the trackers the live pipeline uses
(``src/features/scan_tracker.py``), fed with simulated benign sources. It sends
nothing to the network and needs no model or database.

For each rule and each rate it simulates ``--sources`` independent benign
sources for ``--hours`` and reports:

  - p_source_flagged: share of sources the rule flags at least once
  - flows_tagged: share of their flows that would carry the rule

Arrivals are Poisson by default (``--arrivals poisson``): real automation is
not perfectly periodic, and a mean rate well under the threshold still trips a
sliding window now and then. ``--arrivals fixed`` gives the step function.

Benign shapes:

  brute_force  one client opening new TCP connections to one watched service
               port (Ansible over SSH, a backup job, a monitoring check), rate
               in connections per minute
  dns_burst    one client asking one resolver for distinct names under one
               parent domain (a CDN, a cloud API with per-object hostnames),
               rate in distinct names per second
  port_scan    one monitor that probes K distinct ports of one host every
               ``--probe-interval`` seconds; swept over K, not over a rate

Thresholds and windows come from ``src/config.py``, so set ``HOST_*`` in the
environment to sweep a deployment's values. Usage:

    python scripts/rate_sweep.py                      # all rules, markdown
    python scripts/rate_sweep.py --rule brute_force --rates 1,5,8,10,12,15
    python scripts/rate_sweep.py --csv sweep.csv
"""

import argparse
import csv
import os
import random
import sys
from typing import Dict, List, Sequence

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import config  # noqa: E402
from src.features.scan_tracker import (  # noqa: E402
    BruteForceTracker,
    DnsBurstTracker,
    ScanTracker,
)

DEFAULT_RATES = {
    # per minute: threshold 15 in 60 s is 15/min
    "brute_force": [1, 2, 4, 6, 8, 10, 12, 14, 15, 20],
    # per second: threshold 40 in 10 s is 4/s
    "dns_burst": [0.5, 1, 1.5, 2, 2.5, 3, 3.5, 4, 5],
    # distinct ports probed per round
    "port_scan": [2, 5, 8, 10, 12, 14, 15, 20],
}
UNITS = {"brute_force": "conn/min", "dns_burst": "names/s", "port_scan": "ports/probe"}


def arrival_times(rate_per_s: float, duration_s: float, rng: random.Random, kind: str) -> List[float]:
    if rate_per_s <= 0:
        return []
    if kind == "fixed":
        step = 1.0 / rate_per_s
        n = int(duration_s / step)
        return [i * step for i in range(n)]
    out, t = [], rng.expovariate(rate_per_s)
    while t < duration_s:
        out.append(t)
        t += rng.expovariate(rate_per_s)
    return out


def sweep_brute_force(rate_per_min: float, sources: int, duration_s: float,
                      rng: random.Random, kind: str) -> Dict[str, float]:
    port = config.HOST_BRUTE_PORTS[0] if config.HOST_BRUTE_PORTS else 22
    flagged = tagged = flows = 0
    for i in range(sources):
        tr = BruteForceTracker(config.HOST_BRUTE_CONNS, config.HOST_BRUTE_WINDOW_SECS,
                               ports=[port], flag_ttl=duration_s + 1)
        src, dst = f"10.0.{i // 250}.{i % 250 + 1}", "192.168.1.20"
        times = arrival_times(rate_per_min / 60.0, duration_s, rng, kind)
        for n, ts in enumerate(times):
            tr.observe(src, dst, port, 32768 + n % 28000, ts)
        hits = sum(1 for ts in times if tr.hits(src, dst, port, ts))
        flows += len(times)
        tagged += hits
        flagged += hits > 0
    return {"p_source_flagged": flagged / sources, "flows_tagged": tagged / flows if flows else 0.0,
            "flows": flows}


def sweep_dns_burst(rate_per_s: float, sources: int, duration_s: float,
                    rng: random.Random, kind: str) -> Dict[str, float]:
    flagged = tagged = flows = 0
    for i in range(sources):
        tr = DnsBurstTracker(config.HOST_DNS_QNAMES, config.HOST_DNS_WINDOW_SECS,
                             flag_ttl=duration_s + 1)
        src, dst = f"10.1.{i // 250}.{i % 250 + 1}", "192.168.1.62"
        times = arrival_times(rate_per_s, duration_s, rng, kind)
        for n, ts in enumerate(times):
            tr.observe(src, dst, f"obj-{n}.cdn.example.net", ts)
        hits = sum(1 for ts in times if tr.hits(src, dst, ts))
        flows += len(times)
        tagged += hits
        flagged += hits > 0
    return {"p_source_flagged": flagged / sources, "flows_tagged": tagged / flows if flows else 0.0,
            "flows": flows}


def sweep_port_scan(ports_per_probe: int, sources: int, duration_s: float,
                    rng: random.Random, kind: str, probe_interval: float) -> Dict[str, float]:
    flagged = tagged = flows = 0
    for i in range(sources):
        tr = ScanTracker(config.HOST_SCAN_PORTS, config.HOST_SCAN_WINDOW_SECS,
                         flag_ttl=duration_s + 1)
        src, dst = f"10.2.{i // 250}.{i % 250 + 1}", "192.168.1.20"
        ports = rng.sample(range(1, 65536), ports_per_probe)
        starts = []
        t = rng.uniform(0, probe_interval)
        while t < duration_s:
            for k, p in enumerate(ports):
                ts = t + k * 0.05 + (rng.uniform(0, 0.5) if kind == "poisson" else 0)
                tr.observe(src, dst, p, ts)
                starts.append(ts)
            t += probe_interval if kind == "fixed" else rng.expovariate(1.0 / probe_interval)
        hits = sum(1 for ts in starts if tr.hits(src, dst, ts))
        flows += len(starts)
        tagged += hits
        flagged += hits > 0
    return {"p_source_flagged": flagged / sources, "flows_tagged": tagged / flows if flows else 0.0,
            "flows": flows}


def thresholds() -> Dict[str, str]:
    return {
        "brute_force": f"{config.HOST_BRUTE_CONNS} conns / {config.HOST_BRUTE_WINDOW_SECS:g} s",
        "dns_burst": f"{config.HOST_DNS_QNAMES} names / {config.HOST_DNS_WINDOW_SECS:g} s",
        "port_scan": f"{config.HOST_SCAN_PORTS} ports / {config.HOST_SCAN_WINDOW_SECS:g} s",
    }


def run(rules: Sequence[str], rates: Dict[str, List[float]], sources: int, hours: float,
        seed: int, kind: str, probe_interval: float) -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []
    duration = hours * 3600.0
    for rule in rules:
        rng = random.Random(f"{seed}:{rule}")
        for r in rates[rule]:
            if rule == "brute_force":
                res = sweep_brute_force(r, sources, duration, rng, kind)
            elif rule == "dns_burst":
                res = sweep_dns_burst(r, sources, duration, rng, kind)
            else:
                res = sweep_port_scan(int(r), sources, duration, rng, kind, probe_interval)
            rows.append({"rule": rule, "rate": r, "unit": UNITS[rule], **res})
    return rows


def to_markdown(rows: List[Dict[str, object]], args) -> str:
    th = thresholds()
    out = [f"Arrivals: {args.arrivals}; {args.sources} sources x {args.hours:g} h; seed {args.seed}."]
    if "port_scan" in {r["rule"] for r in rows}:
        out[0] += f" port_scan probe interval {args.probe_interval:g} s."
    for rule in dict.fromkeys(str(r["rule"]) for r in rows):
        out += ["", f"### {rule} (threshold {th[rule]})", "",
                f"| rate ({UNITS[rule]}) | P(source flagged in {args.hours:g} h) | flows tagged |",
                "|---:|---:|---:|"]
        for r in rows:
            if r["rule"] == rule:
                out.append(f"| {r['rate']:g} | {r['p_source_flagged']:.3f} | {r['flows_tagged']:.4f} |")
    return "\n".join(out)


def _parse_args(argv=None):
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("--rule", choices=sorted(DEFAULT_RATES), action="append",
                   help="rule to sweep (repeatable); default all")
    p.add_argument("--rates", help="comma-separated rates for a single --rule")
    p.add_argument("--sources", type=int, default=200)
    p.add_argument("--hours", type=float, default=1.0)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--arrivals", choices=("poisson", "fixed"), default="poisson")
    p.add_argument("--probe-interval", type=float, default=15.0,
                   help="port_scan: seconds between probe rounds (default 15, a Prometheus scrape)")
    p.add_argument("--csv", help="also write the rows to this CSV file")
    args = p.parse_args(argv)
    if args.rates and (not args.rule or len(args.rule) != 1):
        p.error("--rates needs exactly one --rule")
    return args


def main(argv=None) -> int:
    args = _parse_args(argv)
    rules = args.rule or sorted(DEFAULT_RATES)
    rates = dict(DEFAULT_RATES)
    if args.rates:
        rates[rules[0]] = [float(x) for x in args.rates.split(",") if x.strip()]
    rows = run(rules, rates, args.sources, args.hours, args.seed, args.arrivals, args.probe_interval)
    print(to_markdown(rows, args))
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
