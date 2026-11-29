#!/usr/bin/env python3
"""PCAP replay and detection-coverage measurement.

Replays .pcap files through the same feature extractors and engines as the live
detector, using the packets' own capture times, and (with ground truth) reports
recall per attack class, the false-positive rate on benign flows, which rules fired,
and a sweep over the ensemble threshold.

Ground truth, either or both:
  --labels   CSV, one row per flow: src_ip,dst_ip,src_port,dst_port,protocol,label
             (either direction of the flow matches)
  --attacks  CSV, one row per attack: label,src_ip,dst_ip,dst_port,start,end
             Blank dst_ip / dst_port / start / end match anything. start/end are epoch
             seconds, or "+N" seconds after the first packet of the pcap. A flow is
             attack traffic when the attacker is the flow's initiator (its first packet's
             source) and the flow starts inside the window. Everything unmatched is BENIGN.

The baseline engine is used when MLFLOW_TRACKING_URI points at the MLflow holding the
live-trained model (it is then the same model the detector serves). Not covered: threat-intel
boosts, dedup and suppression. The IF/LSTM files shipped in the repo are demo models, so the
report lists which engines were actually available.

Per-flow export (--flows-csv): one row per scored flow with its true label, ensemble score,
every engine score, the rules that fired and the Hopfield novelty score (shadow mode), plus the
76 flow features with --flows-features. The report then also has a novelty section with a
threshold suggested from this capture's own benign traffic.

Usage:
    python scripts/pcap_replay.py capture.pcap --attacks attacks.csv --report report.md
    python scripts/pcap_replay.py data/test.pcap --labels data/labels.csv --output results.json
    python scripts/pcap_replay.py capture.pcap --attacks attacks.csv --flows-csv flows.csv
"""

import argparse
import csv
import json
import logging
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from scapy.all import PcapReader, IP

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.features.flow_extractor import FLOW_FEATURE_NAMES, FlowExtractor
from src.features.host_extractor import HostExtractor
from src.features.payload_analyzer import analyze_payload, extract_payload_features
from src.capture.dispatcher import _is_ssh_packet
from src.labels import is_benign
from src.engines.registry import supervised, iforest, lstm, baseline, rules, ensemble
from src.ensemble.scorer import EngineScores

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

BENIGN = "BENIGN"
ENGINE_FIELDS = ("supervised", "isolation_forest", "lstm", "baseline", "rules")
SWEEP = (0.5, 0.65, 0.8)
EXPIRE_EVERY_S = 10.0  # how often (capture time) timed-out flows are collected


# ── ground truth ───────────────────────────────────────────────────────────

@dataclass
class AttackRule:
    label: str
    src_ip: str
    dst_ip: str = ""
    dst_port: Optional[int] = None
    start: Optional[str] = None  # epoch seconds or "+N"
    end: Optional[str] = None

    def window(self, t0: float) -> Tuple[float, float]:
        def conv(v, default):
            if v in (None, ""):
                return default
            v = str(v).strip()
            return t0 + float(v[1:]) if v.startswith("+") else float(v)
        return conv(self.start, float("-inf")), conv(self.end, float("inf"))

    def matches(self, key, start_time: float, t0: float) -> bool:
        src, dst, dport = key[0], key[1], key[3]
        if src != self.src_ip:
            return False
        if self.dst_ip and dst != self.dst_ip:
            return False
        if self.dst_port is not None and dport != self.dst_port:
            return False
        lo, hi = self.window(t0)
        return lo <= start_time <= hi


def load_labels(path: str) -> Dict[str, str]:
    """Per-flow labels: 5-tuple key -> label."""
    labels = {}
    with open(path) as f:
        for row in csv.DictReader(f):
            key = f"{row['src_ip']}-{row['dst_ip']}-{row['src_port']}-{row['dst_port']}-{row['protocol']}"
            labels[key] = row["label"]
    logger.info("Loaded %d flow labels from %s", len(labels), path)
    return labels


def load_attacks(path: str) -> List[AttackRule]:
    out = []
    with open(path) as f:
        for row in csv.DictReader(f):
            port = (row.get("dst_port") or "").strip()
            out.append(AttackRule(
                label=row["label"].strip(), src_ip=row["src_ip"].strip(),
                dst_ip=(row.get("dst_ip") or "").strip(),
                dst_port=int(port) if port else None,
                start=(row.get("start") or "").strip() or None,
                end=(row.get("end") or "").strip() or None,
            ))
    logger.info("Loaded %d attack windows from %s", len(out), path)
    return out


def flow_key_str(key) -> str:
    src, dst, sp, dp, proto = key
    return f"{src}-{dst}-{sp}-{dp}-{proto}"


def true_label(key, start_time, t0, labels, attacks) -> str:
    if labels:
        src, dst, sp, dp, proto = key
        for k in (flow_key_str(key), flow_key_str((dst, src, dp, sp, proto))):
            if k in labels:
                return labels[k]
    for rule in attacks or ():
        if rule.matches(key, start_time, t0):
            return rule.label
    return BENIGN


# ── metrics ────────────────────────────────────────────────────────────────

@dataclass
class EvalResult:
    """Per-flow predictions plus the metrics derived from them."""
    predictions: List[dict] = field(default_factory=list)

    def _counts(self, flt=None, thr=None):
        tp = fp = tn = fn = 0
        for p in self.predictions:
            if flt and not flt(p):
                continue
            attack = p["true_label"] != BENIGN
            hit = p["is_anomaly"] if thr is None else p["ensemble_score"] >= thr
            if attack and hit:
                tp += 1
            elif attack:
                fn += 1
            elif hit:
                fp += 1
            else:
                tn += 1
        return tp, fp, tn, fn

    @property
    def tp(self): return self._counts()[0]
    @property
    def fp(self): return self._counts()[1]
    @property
    def tn(self): return self._counts()[2]
    @property
    def fn(self): return self._counts()[3]

    @property
    def precision(self) -> float:
        return self.tp / max(self.tp + self.fp, 1)

    @property
    def recall(self) -> float:
        return self.tp / max(self.tp + self.fn, 1)

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / max(p + r, 1e-9)

    @property
    def accuracy(self) -> float:
        tp, fp, tn, fn = self._counts()
        return (tp + tn) / max(tp + fp + tn + fn, 1)

    @staticmethod
    def _rates(tp, fp, tn, fn) -> dict:
        return {
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": round(tp / max(tp + fp, 1), 4),
            "recall": round(tp / max(tp + fn, 1), 4),
            "fp_rate": round(fp / max(fp + tn, 1), 4),
        }

    def per_class(self) -> Dict[str, dict]:
        out = {}
        for label in sorted({p["true_label"] for p in self.predictions} - {BENIGN}):
            rows = [p for p in self.predictions if p["true_label"] == label]
            detected = [p for p in rows if p["is_anomaly"]]
            rule_counts = Counter(r for p in detected for r in p["triggered_rules"])
            out[label] = {
                "flows": len(rows), "detected": len(detected),
                "recall": round(len(detected) / max(len(rows), 1), 4),
                "top_rules": dict(rule_counts.most_common(3)),
            }
        return out

    def benign_split(self, thr=None) -> Dict[str, dict]:
        """False positives on benign flows, split by whether an attacker host initiated them.

        An attacker host's own benign traffic (its monitoring probes, DNS...) sits next to its
        attacks, and per-source rules such as port_scan flag it too, so it inflates the FP rate
        of a red-team capture. "other_hosts" is the figure comparable with a deployment.
        """
        out = {}
        for name, want in (("attacker_hosts", True), ("other_hosts", False)):
            _, fp, tn, _ = self._counts(
                flt=lambda p, w=want: p["true_label"] == BENIGN and bool(p.get("attacker_host")) == w,
                thr=thr)
            out[name] = {"flows": fp + tn, "flagged": fp, "fp_rate": round(fp / max(fp + tn, 1), 4)}
        return out

    def sweep(self, thresholds=SWEEP) -> Dict[str, dict]:
        res = {}
        for t in thresholds:
            tp, fp, tn, fn = self._counts(thr=t)
            res[str(t)] = self._rates(tp, fp, tn, fn)
            res[str(t)]["fp_rate_other_hosts"] = self.benign_split(thr=t)["other_hosts"]["fp_rate"]
        return res

    def to_dict(self) -> dict:
        tp, fp, tn, fn = self._counts()
        d = {"total_flows": len(self.predictions), "accuracy": round(self.accuracy, 4),
             "f1": round(self.f1, 4)}
        d.update(self._rates(tp, fp, tn, fn))
        d["benign_split"] = self.benign_split()
        return d


# ── replay ─────────────────────────────────────────────────────────────────

def run_detection(record, flow_vec, host_vec, payload_matches) -> dict:
    """Run all engines on one flow and return the prediction dict."""
    scores = EngineScores()

    # Same calls as the live dispatcher/pipeline: payload features go to the supervised engine,
    # and benign labels are recognised by src.labels.is_benign ("Benign", "BENIGN", ...).
    payload_features = extract_payload_features(record.fwd_payloads)
    if flow_vec is not None and supervised.is_available:
        # Same choice as src/pipeline.py: the FT-Transformer also returns the Hopfield novelty.
        if callable(getattr(type(supervised), "predict_with_novelty", None)):
            result = supervised.predict_with_novelty(flow_vec, payload_features)
            if result:
                label, conf, scores.novelty = result
                result = (label, conf)
        else:
            result = supervised.predict(flow_vec, payload_features)
        if result:
            label, conf = result
            scores.supervised = 0.0 if is_benign(label) else conf
            scores.attack_type = label
            scores.supervised_confidence = conf

    if host_vec is not None and iforest.is_available:
        scores.isolation_forest = iforest.anomaly_score(host_vec)

    if host_vec is not None and lstm.is_available:
        lstm.update(record.key[0], host_vec)
        scores.lstm = lstm.anomaly_score(record.key[0])

    # Baseline engine (live-trained model loaded from MLflow when MLFLOW_TRACKING_URI is set),
    # fed in the same order as src/pipeline.py: update the ring buffer, then score.
    if host_vec is not None and baseline.is_available:
        baseline.update(record.key[0], host_vec)
        scores.baseline = baseline.anomaly_score(record.key[0], host_vec)

    if flow_vec is not None:
        rule_score, triggered = rules.evaluate(record, flow_vec, payload_matches)
        scores.rules = rule_score
        scores.triggered_rules = triggered

    result = ensemble.score(scores)

    # Ablation: the same flow scored with one engine switched off (None = "no opinion", so the
    # scorer redistributes its weight). Shows which engine pushes a flow over the threshold.
    ablation = {}
    for name in ENGINE_FIELDS:
        if getattr(scores, name) is None:
            continue
        r = ensemble.score(replace(scores, **{name: None}))
        ablation[name] = {"score": round(r.score, 4), "is_anomaly": bool(r.is_anomaly)}

    return {
        "engine_scores": {n: (None if getattr(scores, n) is None else round(float(getattr(scores, n)), 4))
                          for n in ENGINE_FIELDS},
        "ablation": ablation,
        "flow_key": flow_key_str(record.key),
        "src_ip": record.key[0],
        "dst_ip": record.key[1],
        "src_port": record.key[2],
        "dst_port": record.key[3],
        "protocol": record.key[4],
        "start_time": getattr(record, "start_time", None),
        "novelty": None if scores.novelty is None else round(float(scores.novelty), 6),
        "ensemble_score": round(result.score, 4),
        "is_anomaly": bool(result.is_anomaly),
        "attack_type": scores.attack_type,
        "active_engines": result.active_engines,
        "triggered_rules": list(scores.triggered_rules or []),
    }


def replay_pcap(pcap_path: str, labels=None, attacks=None, keep_features: bool = False) -> EvalResult:
    """Replay one PCAP, scoring flows as they expire (capture time), like the live path."""
    logger.info("Processing %s", pcap_path)
    flow_extractor = FlowExtractor()
    host_extractor = HostExtractor()
    # Payload hits belong to their own flow (as in the live pipeline), never to the whole source host.
    payload_hits: Dict[tuple, List[str]] = defaultdict(list)
    ssh_flows: set = set()
    result = EvalResult()
    attacker_ips = {rule.src_ip for rule in attacks or ()}
    state: Dict[str, float] = {"t0": 0.0}
    started = False

    def score(batch, now):
        for record, flow_vec in batch:
            host_vec = host_extractor.extract_features(record.key[0], now=now)
            record.host_hits = host_extractor.host_hits(
                record.key[0], record.key[1], record.key[3], record.start_time, record.last_time)
            matches = list(set(payload_hits.get(record.key, [])))
            pred = run_detection(record, flow_vec, host_vec, matches)
            pred["true_label"] = true_label(
                record.key, record.start_time, state["t0"], labels, attacks)
            pred["attacker_host"] = record.key[0] in attacker_ips
            pred["file"] = pcap_path
            if keep_features and flow_vec is not None:
                pred["features"] = [float(x) for x in flow_vec]
            result.predictions.append(pred)

    pkt_count = 0
    ts = 0.0
    last_expire = 0.0
    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            if not pkt.haslayer(IP):
                continue
            ts = float(pkt.time)
            if not started:
                started = True
                state["t0"] = ts
                last_expire = ts
            flow_ref = flow_extractor.process_packet(pkt, timestamp=ts)
            host_extractor.process_packet(pkt, timestamp=ts)
            matches = analyze_payload(pkt)
            # Same rules as Dispatcher.dispatch(): no payload matches on SSH flows (dropping
            # any collected before the flow was recognised), and only forward packets count,
            # so a server's response (e.g. an HTML page with <script>) is not read as an attack.
            if flow_ref:
                key = flow_ref[0]
                if key in ssh_flows or _is_ssh_packet(key, pkt):
                    ssh_flows.add(key)
                    payload_hits.pop(key, None)
                elif matches and flow_ref[1]:
                    payload_hits[key].extend(matches)
            pkt_count += 1
            if ts - last_expire >= EXPIRE_EVERY_S:
                score(flow_extractor.collect_expired(now=ts), ts)
                last_expire = ts

    end = ts if pkt_count else 0.0
    score(flow_extractor.collect_all(), end)
    logger.info("Processed %d packets, scored %d flows", pkt_count, len(result.predictions))
    return result


# ── per-flow export and novelty ────────────────────────────────────────────

FLOW_CSV_FIELDS = (
    "file", "flow_key", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "start_time",
    "true_label", "attacker_host", "ensemble_score", "is_anomaly", "attack_type", *ENGINE_FIELDS,
    "triggered_rules", "novelty",
)


def write_flows_csv(predictions: List[dict], path: str, with_features: bool = False) -> int:
    """One row per scored flow; the 76 flow features as f_<name> columns when asked."""
    feature_cols = [f"f_{n}" for n in FLOW_FEATURE_NAMES] if with_features else []
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(FLOW_CSV_FIELDS) + feature_cols, extrasaction="ignore")
        w.writeheader()
        for p in predictions:
            row = {k: p.get(k) for k in FLOW_CSV_FIELDS}
            row.update(p["engine_scores"])
            row["triggered_rules"] = ";".join(p.get("triggered_rules") or [])
            row["novelty"] = "" if p.get("novelty") is None else p["novelty"]
            if with_features:
                feats = p.get("features") or [""] * len(feature_cols)
                row.update(zip(feature_cols, feats))
            w.writerow(row)
    return len(predictions)


def novelty_threshold() -> Optional[float]:
    scorer = getattr(supervised, "novelty_scorer", None)
    return None if scorer is None else float(scorer.threshold)


def novelty_summary(agg: "EvalResult", current: Optional[float], quantile: float = 0.99) -> Optional[dict]:
    """Novelty per true label, at the deployed threshold and at one suggested from this
    capture's benign flows (their `quantile`). None when no flow has a novelty score."""
    scored = [p for p in agg.predictions if p.get("novelty") is not None]
    if not scored:
        return None
    benign = sorted(p["novelty"] for p in scored if p["true_label"] == BENIGN)
    suggested = None
    if benign:
        idx = min(len(benign) - 1, max(0, int(round(quantile * (len(benign) - 1)))))
        suggested = benign[idx]
    labels = [BENIGN] + sorted({p["true_label"] for p in scored} - {BENIGN})
    per_label = {}
    for label in labels:
        vals = sorted(p["novelty"] for p in scored if p["true_label"] == label)
        if not vals:
            continue
        per_label[label] = {
            "flows": len(vals),
            "median": round(vals[len(vals) // 2], 4),
            "above_current": (round(sum(v >= current for v in vals) / len(vals), 4)
                              if current is not None else None),
            "above_suggested": (round(sum(v >= suggested for v in vals) / len(vals), 4)
                                if suggested is not None else None),
        }
    return {"current_threshold": current, "suggested_threshold": suggested,
            "suggested_quantile": quantile, "benign_flows": len(benign), "per_label": per_label}


def novelty_report_lines(summary: dict) -> List[str]:
    cur, sug = summary["current_threshold"], summary["suggested_threshold"]
    def fmt(v):
        return "-" if v is None else f"{v:.4f}"

    def pct(v):
        return "-" if v is None else f"{v:.1%}"

    lines = ["", "## Hopfield novelty (shadow mode)", "",
             f"Deployed threshold: {fmt(cur)}. Suggested from this capture: {fmt(sug)} "
             f"(q{summary['suggested_quantile']:g} of {summary['benign_flows']} benign flows). "
             "Higher = less like any class the supervised model knows; it has no ensemble weight.", "",
             "| Class | Flows | Median | >= deployed | >= suggested |", "|---|---|---|---|---|"]
    for label, d in summary["per_label"].items():
        lines.append(f"| {label} | {d['flows']} | {d['median']:.4f} | {pct(d['above_current'])} | "
                     f"{pct(d['above_suggested'])} |")
    lines += ["", "Only meaningful when the capture's benign traffic is representative of the "
              "deployment, and the suggested value should come from several captures, not one."]
    return lines


# ── report ─────────────────────────────────────────────────────────────────

def engines_available() -> dict:
    return {"supervised": supervised.is_available, "isolation_forest": iforest.is_available,
            "lstm": lstm.is_available, "baseline": baseline.is_available, "rules": True}


def markdown_report(agg: EvalResult, files: List[str], threshold: float) -> str:
    lines = ["# CNDS detection coverage (PCAP replay)", "",
             f"Files: {', '.join(files)}", f"Ensemble threshold: {threshold}", "",
             "Engines available: " + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in engines_available().items()),
             ""]
    info = baseline.get_info()
    if info["available"]:
        lines += [f"Baseline model: version {info['version']} (LSTM threshold {info['threshold']:.3f}). "
                  "It was trained on the live network it came from, not on this capture.", ""]
    else:
        lines += ["Baseline engine not loaded (set MLFLOW_TRACKING_URI to the MLflow that holds "
                  "`cnds-unsupervised-baseline`). Without it the scorer redistributes its weight "
                  "onto the other engines, so scores are NOT comparable with a deployment that has it.", ""]
    lines += ["Not covered: threat-intel boosts, per-(src, type, rules) dedup, suppression rules.", ""]
    lines += ["## Recall per attack class", "", "| Class | Flows | Detected | Recall | Rules that fired |", "|---|---|---|---|---|"]
    for label, d in agg.per_class().items():
        rules_txt = ", ".join(f"{r} ({n})" for r, n in d["top_rules"].items()) or "none"
        lines.append(f"| {label} | {d['flows']} | {d['detected']} | {d['recall']:.0%} | {rules_txt} |")
    _tp, fp, tn, _fn = agg._counts()
    lines += ["", "## Mean engine score per class", "",
              "| Class | " + " | ".join(ENGINE_FIELDS) + " |", "|---|" + "---|" * len(ENGINE_FIELDS)]
    for label in ["BENIGN"] + list(agg.per_class()):
        rows = [p for p in agg.predictions if p["true_label"] == label]
        cells = []
        for n in ENGINE_FIELDS:
            vals = [p["engine_scores"][n] for p in rows if p["engine_scores"][n] is not None]
            cells.append(f"{sum(vals) / len(vals):.2f}" if vals else "-")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines += ["", "## Ablation: switch one engine off", "",
              "Flows flagged when the engine is removed and its weight redistributed "
              "(a large drop in false positives points at the engine producing them).", "",
              "| Engine removed | Benign flagged | Attack recall |", "|---|---|---|"]
    ben = [p for p in agg.predictions if p["true_label"] == BENIGN]
    att = [p for p in agg.predictions if p["true_label"] != BENIGN]
    base_fp = sum(p["is_anomaly"] for p in ben)
    base_tp = sum(p["is_anomaly"] for p in att)
    lines.append(f"| none (baseline run) | {base_fp}/{len(ben)} | {base_tp}/{len(att)} |")
    for n in ENGINE_FIELDS:
        if not any(n in p["ablation"] for p in agg.predictions):
            continue
        fp_n = sum(p["ablation"].get(n, {"is_anomaly": p["is_anomaly"]})["is_anomaly"] for p in ben)
        tp_n = sum(p["ablation"].get(n, {"is_anomaly": p["is_anomaly"]})["is_anomaly"] for p in att)
        lines.append(f"| {n} | {fp_n}/{len(ben)} | {tp_n}/{len(att)} |")
    split = agg.benign_split()
    att_b, oth_b = split["attacker_hosts"], split["other_hosts"]
    lines += ["", "## Benign traffic", "",
              f"{fp + tn} benign flows, {fp} flagged (false-positive rate {fp / max(fp + tn, 1):.1%}).", ""]
    if att_b["flows"]:
        lines += [f"- Started by an attacker host (benign traffic of the attacking machines): "
                  f"{att_b['flagged']}/{att_b['flows']} flagged ({att_b['fp_rate']:.1%}). Per-source rules "
                  "such as port_scan flag these next to the attacks, and live dedup folds them into one alert.",
                  f"- **Started by any other host: {oth_b['flagged']}/{oth_b['flows']} flagged "
                  f"({oth_b['fp_rate']:.1%})** — the figure comparable with a deployment.", ""]
    lines += ["## Threshold sweep (score >= threshold)", "",
              "| Threshold | Recall | FP rate | FP rate (other hosts) | Precision |", "|---|---|---|---|---|"]
    for t, r in agg.sweep().items():
        lines.append(f"| {t} | {r['recall']:.0%} | {r['fp_rate']:.1%} | {r['fp_rate_other_hosts']:.1%} | "
                     f"{r['precision']:.0%} |")
    summary = novelty_summary(agg, novelty_threshold())
    if summary:
        lines += novelty_report_lines(summary)
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="PCAP replay and detection-coverage measurement")
    parser.add_argument("pcap_files", nargs="+", help="PCAP file(s) to process")
    parser.add_argument("--labels", help="CSV with per-flow ground-truth labels")
    parser.add_argument("--attacks", help="CSV with attack windows (label,src_ip,dst_ip,dst_port,start,end)")
    parser.add_argument("--output", "-o", default="eval_results.json", help="Output JSON file")
    parser.add_argument("--report", help="Also write a Markdown report here")
    parser.add_argument("--threshold", type=float, help="Override ensemble threshold")
    parser.add_argument("--flows-csv", help="Write one CSV row per scored flow here")
    parser.add_argument("--flows-features", action="store_true",
                        help="With --flows-csv, also write the 76 flow features (f_<name> columns)")
    args = parser.parse_args()
    if args.flows_features and not args.flows_csv:
        parser.error("--flows-features needs --flows-csv")

    from src import config
    if args.threshold:
        config.ENSEMBLE_THRESHOLD = args.threshold

    labels = load_labels(args.labels) if args.labels else None
    attacks = load_attacks(args.attacks) if args.attacks else None

    aggregate = EvalResult()
    per_file = {}
    used = []
    for pcap_path in args.pcap_files:
        if not Path(pcap_path).exists():
            logger.warning("File not found: %s", pcap_path)
            continue
        res = replay_pcap(pcap_path, labels, attacks, keep_features=args.flows_features)
        used.append(pcap_path)
        per_file[pcap_path] = {"metrics": res.to_dict(), "per_class": res.per_class(),
                               "predictions": [{k: v for k, v in p.items() if k != "features"}
                                               for p in res.predictions]}
        aggregate.predictions.extend(res.predictions)

    out = {"files": per_file, "aggregate": aggregate.to_dict(),
           "per_class": aggregate.per_class(), "threshold_sweep": aggregate.sweep(),
           "threshold": config.ENSEMBLE_THRESHOLD, "engines": engines_available(),
           "novelty": novelty_summary(aggregate, novelty_threshold())}
    with open(args.output, "w") as f:
        json.dump(out, f, indent=2)
    logger.info("Results written to %s", args.output)
    logger.info("Aggregate: P=%.3f R=%.3f F1=%.3f", aggregate.precision, aggregate.recall, aggregate.f1)
    if args.flows_csv:
        n = write_flows_csv(aggregate.predictions, args.flows_csv, with_features=args.flows_features)
        logger.info("Per-flow CSV (%d flows) written to %s", n, args.flows_csv)
    if args.report:
        Path(args.report).write_text(markdown_report(aggregate, used, config.ENSEMBLE_THRESHOLD))
        logger.info("Report written to %s", args.report)


if __name__ == "__main__":
    main()
