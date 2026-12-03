"""Deterministic grounding check for a triage answer.

The prompt tells the model to quote numbers exactly as they appear in the
data. This module checks that it did, without calling another model: every
IPv4 address, date and number in an evidence fact tagged ``alert`` or
``ip_profile`` must be present in the alert or the IP profile of the context the
runner built. Both sections are searched for either tag: the model compares them
all the time ("this alert, 2026-10-30, is outside the profile window").
Facts tagged with other sources (incidents, mitigation, suppression, config)
come from tools the runner did not call in agent mode, so they are not
checked here.

It also compares the model's ATT&CK techniques with the ones CNDS derived
deterministically for the alert (``enrichment/mitre.py``). A technique the
model adds is not an error (the enrichment table is small), but it is noted.

Like :mod:`.policy`, it never touches the alert: an ungrounded answer is
stored as ``needs_human`` with a note, and the raw model verdict stays in
``model_verdict``.
"""

import re
from typing import Any, Dict, Iterable, List, Set, Tuple

CHECKED_SOURCES = ("alert", "ip_profile")

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_NUM_RE = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w.]*\d)")
# ISO dates, optionally with a time and zone: compared as dates (YYYY-MM-DD).
_DATE_RE = re.compile(
    r"(?<!\d)(\d{4}-\d{2}-\d{2})(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?(?:Z|[+-]\d{2}:?\d{2})?(?!\d)"
)
# "2026-11-29T15:50:20": without this the 29 is read as part of a token ("29T15")
_DIGIT_T_DIGIT_RE = re.compile(r"(?<=\d)T(?=\d)")
# Small integers are usually counts the model derives ("2 of 5 engines") or
# ordinals, not quoted values. Checking them would flag honest answers.
_SMALL_INT_MAX = 10


def _walk(value: Any) -> Iterable[Any]:
    if isinstance(value, dict):
        for v in value.values():
            yield from _walk(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _walk(v)
    else:
        yield value


def _context_tokens(section: Any) -> Tuple[Set[str], Set[str], List[float]]:
    """IPv4 strings, dates (YYYY-MM-DD) and numeric values present anywhere in ``section``.

    Numbers inside timestamps are kept too, so a fact quoting only the time
    ("last seen at 18:19") is still grounded.
    """
    ips: Set[str] = set()
    dates: Set[str] = set()
    nums: List[float] = []
    for leaf in _walk(section):
        if isinstance(leaf, bool) or leaf is None:
            continue
        if isinstance(leaf, (int, float)):
            nums.append(float(leaf))
            continue
        text = str(leaf)
        ips.update(_IPV4_RE.findall(text))
        dates.update(_DATE_RE.findall(text))
        text = _DIGIT_T_DIGIT_RE.sub(" ", _IPV4_RE.sub(" ", text))
        for tok in _NUM_RE.findall(text):
            nums.append(float(tok))
    return ips, dates, nums


def _decimals(token: str) -> int:
    return len(token.split(".", 1)[1]) if "." in token else 0


def _number_grounded(token: str, nums: List[float]) -> bool:
    """True when ``token`` equals a context value, or is that value rounded."""
    value = float(token)
    tol = 0.5 * 10 ** (-_decimals(token)) + 1e-9
    for n in nums:
        if abs(n - value) <= tol:
            return True
        # "81%" quoting a score of 0.81
        if 0 <= n <= 1 and abs(n * 100 - value) <= tol:
            return True
    return False


def ungrounded_tokens(fact: str, section: Any) -> List[str]:
    """Values quoted in ``fact`` that do not appear in ``section``."""
    ips, dates, nums = _context_tokens(section)
    missing: List[str] = []
    for ip in _IPV4_RE.findall(fact):
        if ip not in ips:
            missing.append(ip)
    for day in _DATE_RE.findall(fact):
        if day not in dates:
            missing.append(day)
    rest = _DATE_RE.sub(" ", _IPV4_RE.sub(" ", fact))
    for tok in _NUM_RE.findall(rest):
        if "." not in tok and abs(int(tok)) <= _SMALL_INT_MAX:
            continue
        if not _number_grounded(tok, nums):
            missing.append(tok)
    return missing


def _alert_technique_ids(alert: Dict[str, Any]) -> Set[str]:
    ids: Set[str] = set()
    for t in alert.get("mitre_techniques") or []:
        if isinstance(t, dict) and t.get("id"):
            ids.add(str(t["id"]))
        elif isinstance(t, str):
            ids.add(t)
    return ids


def check_grounding(
    output: Dict[str, Any], context: Dict[str, Any]
) -> Tuple[Dict[str, Any], Dict[str, Any], List[str]]:
    """Return ``(stored_output, report, notes)`` for a guarded model answer.

    ``report`` is persisted with the annotation so the grounding rate can be
    measured per model: ``checked`` facts, the ``ungrounded`` ones with the
    values that were not found, and ``extra_techniques`` the model added.
    """
    out = dict(output)
    notes: List[str] = []
    ungrounded: List[Dict[str, Any]] = []
    checked = 0
    searched = [context.get(src) or {} for src in CHECKED_SOURCES]

    for i, ev in enumerate(out.get("evidence", [])):
        if ev.get("source") not in CHECKED_SOURCES:
            continue
        checked += 1
        missing = ungrounded_tokens(ev.get("fact", ""), searched)
        if missing:
            ungrounded.append({"index": i, "source": ev["source"], "values": missing})

    alert_ids = _alert_technique_ids(context.get("alert") or {})
    extra = [t for t in out.get("mitre_techniques", []) if t not in alert_ids]

    if ungrounded:
        values = sorted({v for u in ungrounded for v in u["values"]})
        notes.append(
            f"{len(ungrounded)} of {checked} checked evidence facts quote values not in "
            f"the context ({', '.join(values[:6])})"
            + (f": verdict {out['verdict']} -> needs_human" if out["verdict"] != "needs_human" else "")
        )
        out["verdict"] = "needs_human"
    if extra:
        notes.append(
            "mitre_techniques not derived by CNDS for this alert: " + ", ".join(extra)
        )

    report = {
        "checked": checked,
        "ungrounded": ungrounded,
        "extra_techniques": extra,
        "grounded": not ungrounded,
    }
    return out, report, notes
