"""Alert deduplication key, shared by the capture pipeline and POST /api/predict.

Alerts from one source are folded within DEDUP_WINDOW_SECS when they share this
key. It used to be ``(src_ip, attack_type)`` only. The supervised model labels most
rule-detected attack flows ``Benign``, so a port scan, an SSH brute force and a DNS
exfiltration burst from the same host all collapsed into the first alert of the
window and the later, often more serious, ones were never stored (cnds-red-team
killchain-01 on raspi-189: 8 attack phases, 2 alerts). The set of triggered rules
is now part of the key: a different detection from the same source gets its own
alert, while the hundreds of flows of one scan (same rules) still fold into one.
"""

from __future__ import annotations

from typing import Iterable, Optional, Tuple


def alert_dedup_key(
    src_ip: str, attack_type: Optional[str], triggered_rules: Optional[Iterable[str]]
) -> Tuple[str, str, Tuple[str, ...]]:
    return (src_ip, attack_type or "unknown", tuple(sorted(set(triggered_rules or ()))))
