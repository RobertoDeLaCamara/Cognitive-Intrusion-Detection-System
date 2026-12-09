#!/usr/bin/env python3
"""Measure how well the triage agent agrees with the analyst.

Ground truth comes from the analyst, not from the model: the alert's
``label`` (``tp`` real attack, ``fp`` false positive), set from the dashboard
or with ``PATCH /api/alerts/{id}`` (cnds-red-team ``label`` sets ``tp`` on
campaign alerts). Alerts without a label still count when their ``notes``
start with ``[tp]`` or ``[fp]`` (the older convention). This script joins those
labels with the latest triage annotation of each alert and reports:

  - coverage: labelled alerts that have an annotation
  - deferral rate: share of needs_human verdicts
  - precision / recall of likely_malicious on the decided alerts
  - agreement on decided alerts, and how often the policy guards fired
  - how many ok annotations failed the grounding check (quoted values not in
    the alert or IP profile; see src/triage/grounding.py)
  - mean cost and latency per annotation

Usage:
    python scripts/eval_triage.py [--hours 720] [--json]
        [--model M] [--mode workflow|agent] [--since ISO] [--blind]

The filters pick which annotation counts for each alert (the latest one that
matches), so two runs on the same sample can be compared side by side, e.g.
``--blind --model gemma4:12b`` against ``--blind --model claude-opus-5-5``.
``--blind`` keeps only annotations made with ``python -m src.triage --blind``
(no analyst notes in the context), the only ones valid on labelled alerts.

Start with ~20 labelled alerts: big prompt or model changes show up even on a
small set, and the set grows as you keep labelling.
"""

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import select  # noqa: E402

from src.api.database import AsyncSessionLocal  # noqa: E402
from src.api.models import Alert, TriageAnnotation  # noqa: E402
from src.timeutils import utcnow  # noqa: E402


def label_of(notes, label=None):
    """``tp`` / ``fp`` from the alert's label, else from a ``[tp]``/``[fp]`` notes prefix."""
    if label in ("tp", "fp"):
        return label
    if not notes:
        return None
    head = notes.strip().lower()
    if head.startswith("[tp]"):
        return "tp"
    if head.startswith("[fp]"):
        return "fp"
    return None


def compute(rows):
    """rows: (label, verdict, status, policy_notes, cost_usd, duration_ms[, evidence])."""
    n = len(rows)
    decided = [r for r in rows if r[1] in ("likely_malicious", "likely_benign")]
    tp = sum(1 for r in decided if r[0] == "tp" and r[1] == "likely_malicious")
    fp = sum(1 for r in decided if r[0] == "fp" and r[1] == "likely_malicious")
    fn = sum(1 for r in decided if r[0] == "tp" and r[1] == "likely_benign")
    tn = sum(1 for r in decided if r[0] == "fp" and r[1] == "likely_benign")
    costs = [r[4] for r in rows if r[4] is not None]
    lat = [r[5] for r in rows if r[5] is not None]
    return {
        "labelled_and_annotated": n,
        "deferral_rate": round(1 - len(decided) / n, 3) if n else None,
        "decided": len(decided),
        "confusion_on_decided": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision_malicious": round(tp / (tp + fp), 3) if tp + fp else None,
        "recall_malicious": round(tp / (tp + fn), 3) if tp + fn else None,
        "agreement_on_decided": round((tp + tn) / len(decided), 3) if decided else None,
        "invalid_or_error": sum(1 for r in rows if r[2] != "ok"),
        "guards_fired": sum(1 for r in rows if r[3]),
        "ungrounded": sum(
            1 for r in rows
            if len(r) > 6 and not ((r[6] or {}).get("grounding") or {}).get("grounded", True)
        ),
        "mean_cost_usd": round(sum(costs) / len(costs), 4) if costs else None,
        "mean_latency_ms": int(sum(lat) / len(lat)) if lat else None,
    }


def matches(ann, model=None, mode=None, since=None, blind=False):
    """Whether an annotation belongs to the run being measured."""
    if model is not None and ann.model != model:
        return False
    if mode is not None and ann.mode != mode:
        return False
    if since is not None and (ann.created_at is None or ann.created_at < since):
        return False
    if blind and (ann.evidence or {}).get("context") != "blind":
        return False
    return True


async def collect(hours, model=None, mode=None, since=None, blind=False):
    cutoff = utcnow() - timedelta(hours=hours)
    async with AsyncSessionLocal() as db:
        alerts = (await db.execute(
            select(Alert).where(Alert.timestamp >= cutoff)
        )).scalars().all()
        labelled = {a.id: label_of(a.notes, a.label) for a in alerts if label_of(a.notes, a.label)}
        rows = []
        for alert_id, label in labelled.items():
            anns = (await db.execute(
                select(TriageAnnotation)
                .where(TriageAnnotation.alert_id == alert_id)
                .order_by(TriageAnnotation.created_at.desc(), TriageAnnotation.id.desc())
            )).scalars().all()
            ann = next((a for a in anns if matches(a, model, mode, since, blind)), None)
            if ann:
                rows.append((label, ann.verdict, ann.status, ann.policy_notes,
                             ann.cost_usd, ann.duration_ms, ann.evidence))
        return len(labelled), rows


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--hours", type=int, default=720)
    p.add_argument("--json", action="store_true")
    p.add_argument("--model", help="only annotations from this model")
    p.add_argument("--mode", choices=("workflow", "agent"), help="only annotations in this mode")
    p.add_argument("--since", type=datetime.fromisoformat,
                   help="only annotations created at/after this UTC time (ISO 8601)")
    p.add_argument("--blind", action="store_true", help="only blind-context annotations")
    args = p.parse_args()

    n_labelled, rows = asyncio.run(
        collect(args.hours, args.model, args.mode, args.since, args.blind)
    )
    report = compute(rows)
    report["labelled_alerts"] = n_labelled
    report["coverage"] = round(len(rows) / n_labelled, 3) if n_labelled else None
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for k, v in report.items():
            print(f"{k:24s} {v}")


if __name__ == "__main__":
    main()
