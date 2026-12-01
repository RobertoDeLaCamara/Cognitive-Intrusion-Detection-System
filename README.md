# Cognitive Network Defense System

**CNDS** is a real-time network intrusion detection system that fuses **five** detection engines — supervised ML, unsupervised anomaly detection, temporal sequence modeling, rule-based heuristics, and **external threat intelligence feeds** — into a single weighted ensemble. A Scapy capture loop feeds packets into parallel feature pipelines; alerts are exposed over a FastAPI REST interface backed by SQLite (or PostgreSQL). An optional **Guardian auto-response module** can turn detection into action — automatically blocking a high-severity offender at the DNS level, with a device whitelist and a timed automatic rollback (see [Guardian Auto-Response](#guardian-auto-response-optional) below).

---

**Documentation.** The [`wiki/`](wiki/Home.md) directory is the reference, checked against the code: configuration, API, engines, scoring, deployment, CI. [`doc/`](doc/index.md) holds long-form background (concepts, model internals, MCP server, triage agent, sandbox, articles) and [`docs/adr/`](docs/adr/) the design decisions. If this README or a `doc/` page disagrees with the wiki, the wiki is right.

## Project status

CNDS is at **2.0.0 release candidate** (pre-release): usable on a home LAN, not yet declared stable. It is licensed under the [GNU AGPL v3](LICENSE). What to expect today:

- **Solid:** the rules, and the supervised engine (FT-Transformer trained on UNSW-NB15, F1 macro 0.62 on its test split: one useful signal, not a verdict).
- **Demo only:** the Isolation Forest and LSTM files that `scripts/generate_demo_models.py` produces are trained on **synthetic** data and say nothing about your network. Do not rely on them; the shipped `.env.example` gives them little or no weight.
- **Experimental:** the **baseline engine** (`src/unsupervised`) learns your own traffic and is the intended replacement for the demo models, but it is still being validated: it needs a training window of tens of thousands of flows before it scores anything, and on the one real window evaluated so far a large share of benign traffic scored high. Treat its alerts as hints.
- **Shadow only:** the Hopfield novelty score over the FT-Transformer embedding is logged but has no weight in the ensemble until real traffic shows it is useful.
- **Not yet measured:** detection recall. The false-positive rate was tuned on a live Raspberry Pi 5 deployment (daily alerts fell from hundreds to a few dozen after suppression rules and a higher `ENSEMBLE_THRESHOLD`), but no true positive has been labelled on that deployment yet, so there is no recall or precision figure to quote. `cnds-red-team` is the planned way to produce one.
- **Known detection gaps** (found with the synthetic replay suite on the Raspberry Pi deployment, see [`wiki/Evaluation.md`](wiki/Evaluation.md)): SQL injection, XSS, single-flow SYN floods and, since the host-level rules, TCP port scans (`port_scan`, issue #87: many ports of one target from one host) and brute force against SSH/RDP/FTP/Telnet/SMB/VNC (`brute_force`, issue #88: many connections from one host to one service) and tunneling-style DNS query bursts (`dns_burst`, issue #89: many distinct names under one parent domain from one host) are (rules in `CRITICAL_RULES`). `port_scan` and `brute_force` see TCP connection starts only: UDP scans and activity slower than the threshold per window are not caught; `dns_burst` sees UDP queries only (no DNS over TCP/HTTPS/TLS). A raw-socket SYN flood did not produce an alert from the live detector in tests on 2026-10-21; the cause was Ethernet frame padding counted as TCP payload, which kept the `syn_scan` rule from ever firing on a real capture. It is fixed since 2.0.0-rc.2, and a live `syn_flood` run on 2026-11-06 (raspi-190 to raspi-189) produced a critical `syn_scan` alert.
- **Optional feeds:** the AbuseIPDB feed needs an API key; the default JA3 list is a static abuse.ch file last updated in 2021.
- **Home-lab scale:** developed and run on a small LAN. It has not been load-tested on large networks or against live adversarial traffic.

---

## Architecture

```
[Network Interface]
        │  Scapy packet capture
        ▼
[PacketProcessor]  ── async queue ──►  Worker threads (×4)
        │
        ▼
[Dispatcher]  ── flow expiry ──►  on_flow_complete()
   ├─ FlowExtractor   → 76 CICFlowMeter flow features
   ├─ HostExtractor   → 18 per-IP host features
   ├─ PayloadAnalyzer → regex pattern matches + 10 numeric payload features
   └─ JA3 Extractor   → TLS ClientHello fingerprint (hash + raw string)
        │                                                                             
        ├─► [Supervised Engine]     FT-Transformer (preferred, 76 flow features, UNSW-NB15 schema)
        │                          ↳ falls back to Random Forest if no checkpoint
        ├─► [Isolation Forest]      Novelty score  (18 host features)
        ├─► [LSTM Autoencoder]      Sequence score (18 host features)
        ├─► [Baseline Engine]       Live-trained IF + LSTM from the unsupervised pipeline
        ├─► [Rules Engine]          Threshold + pattern + JA3 rules
        └─► [Threat Intelligence]   External IOC feeds (AbuseIPDB, JA3, MISP)
                │
                ▼
        [Ensemble Scorer]
         weighted confidence fusion + TI boost
                │
        ┌───────┴────────┐
        │   Alert fired  │  → MITRE ATT&CK mapping
        └───────┬────────┘    → logger + SQLite / PostgreSQL  →  FastAPI
                │
                ├─► SIEM (Splunk / Elastic / Syslog-CEF)
                ├─► Webhook / Telegram / ntfy notifications (POST /api/predict path; see note below)
                ├─► [MCP Server] (optional, read-only)  →  Claude Code / Desktop
                └─► [Guardian] (optional)  critical alert → whitelist check →
                                            block src_ip (AdGuard DNS) → auto-rollback timer
```

### Detection Engines

| Engine | Input | Model | Detects |
|---|---|---|---|
| **Supervised (preferred)** | 76 CICFlowMeter flow features | FT-Transformer (PyTorch, ~1.6M params) — Optuna-tuned, F1 macro 0.6197 on UNSW-NB15 test split | 10 attack classes: Benign, Analysis, Backdoor, DoS, Exploits, Fuzzers, Generic, Reconnaissance, Shellcode, Worms |
| **Supervised (fallback)** | 76 CICFlowMeter flow features (+ 10 payload features if retrained) | Random Forest (sklearn Pipeline) | Same 10 attack classes; activates only when no FT-T checkpoint is present |
| **Isolation Forest** | 18 per-IP host features | IsolationForest + StandardScaler. The bundled generator makes a **synthetic demo model** | Novel volumetric anomalies, once fitted on real traffic |
| **LSTM Autoencoder** | 18-feature time-series per IP | PyTorch sequence AE. The bundled generator makes a **synthetic demo model** | Temporal behaviour drift, once fitted on real traffic |
| **Baseline (experimental)** | The same 18 host features | IsolationForest + LSTM Autoencoder trained live on your own traffic (`src/unsupervised`) | Deviations from what this network normally does |
| **Hopfield novelty (shadow, weight 0)** | FT-Transformer CLS embedding | Simplified Hopfield Energy against one prototype per class (`models/unified/she_prototypes.npz`) | Flows unlike any known class; logged as `novelty=` / `[NOVELTY-SHADOW]`, never alerts (see [doc/engines.md](doc/engines.md)) |
| **Rules** | Flow metadata + payload bytes + JA3 hashes | Threshold rules | ICMP floods, SYN scans, SQLi, XSS, LFI, large payloads, asymmetric upload, malicious TLS fingerprints |
| **Threat Intelligence** | IPs, JA3 hashes, domains | External feeds (AbuseIPDB, JA3 blacklists, MISP) | Known-bad IPs, malicious JA3 fingerprints, threat intel domains |

Default ensemble weights (`src/config.py`): Supervised 30 %, Isolation Forest 20 %, Rules 25 %, Baseline 15 %, LSTM 10 %. The shipped `.env.example` sets different values (supervised 40 %, Isolation Forest 10 %, LSTM 0 %, Rules 20 %, Baseline 30 %) because the demo Isolation Forest / LSTM are synthetic; see Configuration.
Any missing engine has its weight redistributed proportionally across the active engines.
Payload regex rules (SQL injection, XSS, path traversal and the rest) are skipped on payloads that look encrypted or compressed: a TLS record header at the start, or a sample of at least 256 bytes with Shannon entropy of 7.0 bits/byte or more. Without this, rare chance matches inside bulk TLS or backup transfers surfaced as `CRITICAL_RULES` alerts (#68). Plaintext attacks are unaffected. SSH flows are skipped too (either end on port 22, or an `SSH-` version banner seen in the flow): interactive SSH packets are encrypted but too short for the entropy check, and chance matches in them raised `CRITICAL_RULES` alerts on plain SSH sessions.
Rules carries a deliberately high weight so a deterministic signature match is actually felt in the blend; in addition, any rule listed in `CRITICAL_RULES` forces an alert regardless of how the weighted engines vote.

**Two detection paths.** The live-capture path (`main.py` → `src/pipeline.py`) runs all five engines plus threat-intel, trusted-outbound filtering and `(src_ip, attack_type, triggered rules)` dedup, then persists the alert with GeoIP and MITRE data. `POST /api/predict` (`src/api/routers/predict.py`) runs only supervised / Isolation Forest / LSTM / rules (no baseline engine, no threat-intel) and additionally applies the IP allow/block lists, confidence decay, suppression rules, incident correlation, the `/ws/alerts` broadcast and webhook/Telegram notifications. Suppression rules are also applied to alerts written by the capture path (since #66; a matching alert is logged and dropped). The other extras (allow/block lists, confidence decay, incident correlation, the `/ws/alerts` broadcast, webhook/Telegram/ntfy notifications) are not invoked for capture-path alerts; the Guardian sends its own notifications.

### Unsupervised Baseline Training

CNDS continuously collects live network feature vectors and autonomously trains baseline anomaly models — no labeled data required. When enough traffic diversity has been observed, a background thread fits a new **IsolationForest** and **LSTM Autoencoder** on the collected window and persists the artifacts to MLflow.

**Trigger conditions** (all four must be satisfied simultaneously). The values below are defaults, not fixed limits: each one is set by an environment variable read in `src/config.py`.

| Condition | Environment variable | Default |
|---|---|---|
| Minimum feature vectors collected | `BASELINE_MIN_VECTORS` | 50,000 |
| Minimum distinct source IPs | `BASELINE_MIN_SRC_IPS` | 20 |
| Minimum elapsed time (seconds) | `BASELINE_MIN_ELAPSED_SECS` | 1800 (30 minutes) |
| Minimum destination-port Shannon entropy (bits) | `BASELINE_MIN_PORT_ENTROPY` | 2.5 |

The defaults suit a large network. A home LAN with about ten talkers never reaches 20 distinct source IPs, so the trigger would never fire; lower the thresholds, for example `BASELINE_MIN_VECTORS=5000 BASELINE_MIN_SRC_IPS=5 BASELINE_MIN_ELAPSED_SECS=900 BASELINE_MIN_PORT_ENTROPY=1.5`. A hard cap of 500,000 vectors overrides the composite trigger regardless of the other conditions.

**Watching progress:** the detector logs a `baseline_progress` line every 30 seconds with each counter against its threshold and the current bottleneck, whether or not it runs with `--api`. Example: `docker logs cnds-detector 2>&1 | grep baseline_progress`. The same counters are exported as `cnds_baseline_*` Prometheus gauges (for example `cnds_baseline_trigger_progress_ratio`); they are served at `/metrics` only when the API runs with `PROMETHEUS_ENABLED=true`.

**Artifact layout** (logged under MLflow experiment `cnds-unsupervised-baseline`, registered as `cnds-unsupervised-baseline`):

```
unsupervised_baseline/
  scaler.joblib          # StandardScaler fitted on training split
  iforest.joblib         # IsolationForest (200 estimators, contamination 0.01)
  lstm_autoencoder.pt    # LSTM Autoencoder weights (PyTorch .pt)
  threshold.txt          # 99th-percentile reconstruction error threshold
  provenance.json        # Window metadata: time range, fire reason, port/protocol histograms
```

If MLflow is not configured, models are still fitted but not persisted; a warning is logged.

**Enable / disable:** set `BASELINE_COLLECTION_ENABLED=false` to disable collection entirely. The default is `true`.

**Drop-counter warning:** while a training run is in progress, incoming samples are silently dropped and counted. When the run completes, a `WARNING` is logged with the total dropped count. A consistently high drop count means training takes longer than one window interval — consider lowering `BASELINE_MIN_VECTORS` or moving the training workload to a dedicated process.

See [`doc/unsupervised.md`](doc/unsupervised.md) for the full developer reference.

### MITRE ATT&CK Mapping

Every alert is automatically enriched with [MITRE ATT&CK](https://attack.mitre.org/) technique IDs. Mappings cover 14 CIC-IDS2017-style attack labels (e.g. `DoS Hulk`, `PortScan`, `Web Attack – XSS`) and 14 rule triggers (including `malicious_ja3`). Techniques are deduplicated when multiple sources map to the same ID. The UNSW-NB15 classes the FT-Transformer actually emits (`Exploits`, `Fuzzers`, `Reconnaissance`, ...) have no entry, except `DoS`, which partial-matches the first `DoS *` key; for those alerts only the rule-based techniques are attached.

Example alert payload:
```json
{
  "attack_type": "DoS Hulk",
  "mitre_techniques": [
    {"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact"}
  ]
}
```

### JA3 TLS Fingerprinting

CNDS extracts [JA3](https://github.com/salesforce/ja3) fingerprints from TLS ClientHello messages in real time. The JA3 hash (MD5 of TLS version, cipher suites, extensions, elliptic curves, and point formats) is:

- Stored on every alert (`ja3_hash`, `ja3_string` columns)
- Checked against a configurable list of known-malicious hashes (`MALICIOUS_JA3_FILE`)
- Flagged by the rules engine as `malicious_ja3` → mapped to MITRE T1071 + T1573

GREASE values (RFC 8701) are filtered before hashing.

### Threat Intelligence Feed Integration

CNDS can enrich detection with indicators of compromise (IOCs) from external threat intelligence feeds. When a flow's source/destination IP or JA3 hash matches a known-bad indicator, the ensemble score receives a **+0.30 boost** and the alert is tagged with `threat_intel_malicious_ip` or `threat_intel_malicious_ja3`.

**Supported feeds:**

| Feed | Environment Variable | Description |
|------|---------------------|-------------|
| [AbuseIPDB](https://www.abuseipdb.com/) | `ABUSEIPDB_URL`, `ABUSEIPDB_API_KEY` | CSV blacklist of malicious IPs |
| JA3 hash lists | `MALICIOUS_JA3_URL` | URL of a JA3 list: one hash per line, or CSV with the hash in the first column (default: abuse.ch SSLBL, a static list last updated in 2021) |
| [MISP](https://www.misp-project.org/) | `MISP_URL`, `MISP_API_KEY` | Pull IP/domain indicators from your MISP instance |

Feeds are refreshed every `THREAT_INTEL_REFRESH_MINUTES` (default: 60) in a background thread. No network calls are made on the detection hot path — all lookups hit an in-memory set. If a feed is unreachable, the existing data is preserved and a warning is logged.

**Example config:**
```bash
# .env
ABUSEIPDB_URL=https://api.abuseipdb.com/api/v2/blacklist
ABUSEIPDB_API_KEY=your-key-here
MALICIOUS_JA3_URL=https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv
THREAT_INTEL_REFRESH_MINUTES=60
```

### Notifications (optional)

`notify_alert()` (`src/enrichment/notifications.py`) fans an alert out to every configured channel once its severity reaches `NOTIFY_MIN_SEVERITY` (default `high`): generic webhooks (`WEBHOOK_URLS`), Telegram (`TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`) and ntfy (`NTFY_URL`). Callers are `POST /api/predict`, the Guardian, drift notices and logwatch alerts.

**ntfy** pushes to phones through a self-hosted or public [ntfy](https://ntfy.sh) server. Setting `NTFY_URL` enables it; priority follows severity (low 2, medium 3, high 4, critical 5) and, when `DASHBOARD_URL` is set, tapping the notification opens the alert. A failed publish is logged and never blocks alerting.

```bash
# .env
NTFY_URL=http://192.168.1.189:2586
NTFY_TOPIC=cnds
NTFY_TOKEN=            # preferred; or NTFY_USER + NTFY_PASSWORD (a write-only user is enough)
```

### Log-based detection — logwatch

`src/logwatch/` detects attacks on exposed services from their application logs instead of packets (sign-up floods, login brute force, a successful login from an address never seen before, admin access from unknown addresses). A parser (`gitea.py`) turns access-log lines into events, `engine.py` (`LogRuleEngine`) evaluates declarative sliding-window rules from `rules/*.yaml` (loaded and validated by `rules.py`; shipped set: `rules/gitea.yaml`, nine rules), and `persist.py` stores each hit as an alert with `source="logwatch"` and notifies the usual channels. Event time, not wall-clock time, drives the windows, so replaying an old log yields the same alerts as live watching. Because the Guardian only acts on `GUARDIAN_ALERT_SOURCES` (default `detector`), logwatch alerts never block anything.

Tune thresholds against real logs without touching the database:

```bash
zcat gitea.log.*.gz | python -m src.logwatch.replay --service gitea --tz Europe/Madrid \
    --trusted 192.168.0.0/16,172.16.0.0/12 -
```

Live watching is opt-in: when `LOKI_URL` is set, the API lifespan starts a watcher (`src/logwatch/service.py`) that polls Loki every `LOGWATCH_POLL_SECS` for the streams in `LOGWATCH_STREAMS`, runs them through the parser and rules, and stores the alerts. A per-stream cursor and a cooldown check against stored alerts make restarts and the 24 h backfill idempotent, and the watcher raises one alert of its own when Loki is unreachable or a stream goes silent. Configuration, deployment and rule tuning are in [doc/logwatch-runbook.md](doc/logwatch-runbook.md).

### Guardian Auto-Response (optional)

CNDS can go beyond detection: the **Guardian** module (`src/guardian/`) is a background asyncio consumer that polls the alerts table for new **critical**-severity alerts and automatically mitigates the offending `src_ip` — without touching the packet-capture hot path (it only ever reads what `src/pipeline.py` already wrote).

- **Enforcement backend:** DNS-level blocking via [AdGuard Home](https://adguard.com/en/adguard-home/overview.html)'s access-control API (`/control/access/list` + `/control/access/set`). The backend is a small `Protocol` (`src/guardian/backends.py`), so other enforcement points (e.g. an inline nftables bridge) can be added later without touching the decision logic.
- **Whitelist:** `GUARDIAN_WHITELIST` — IPs/CIDRs the guardian will never touch. **Never put a broad LAN range here** (e.g. your own `/24`) — that's exactly the range the detector captures traffic on, so it would silently disable auto-blocking for anything worth blocking. List your own infrastructure and devices explicitly instead.
- **Circuit breaker:** if `GUARDIAN_CIRCUIT_MAX_ACTIONS` auto-blocks fire within `GUARDIAN_CIRCUIT_WINDOW_SECS`, the guardian pauses (and sends one notification) rather than reacting to every alert in a storm.
- **Automatic rollback:** every block expires after `GUARDIAN_BLOCK_MINUTES` and is automatically undone — a false positive locks a device out temporarily, never permanently, unless a human confirms it.
- **Telegram inline buttons (optional):** when `TELEGRAM_BOT_TOKEN`/`TELEGRAM_CHAT_ID` are set, each auto-block is sent with **Confirm** (make permanent) / **Undo now** buttons, handled via long-polling `getUpdates` — not a webhook, since most home/lab deployments have no public HTTPS endpoint for Telegram's servers to call back into. Without a token, the guardian still blocks and auto-rolls-back on schedule; it just can't be confirmed/undone early via chat.
- **Off by default:** `GUARDIAN_ENABLED=false`. Review and populate `GUARDIAN_WHITELIST` before enabling.
- **Runs inside the API process:** `guardian_loop`, `guardian_expiry_loop` and the Telegram listener are started by the FastAPI lifespan, so the Guardian only runs where `src.api.main:app` runs (the `api` compose service, or `main.py --api`) — not in a capture-only `main.py`.

```bash
# .env
GUARDIAN_ENABLED=true
GUARDIAN_MIN_SEVERITY=critical
GUARDIAN_BLOCK_MINUTES=30
GUARDIAN_WHITELIST=192.168.1.1,192.168.1.10,192.168.1.11   # gateway + your own devices
ADGUARD_URL=http://192.168.1.62:8001
ADGUARD_USERNAME=
ADGUARD_PASSWORD=
```

Every action is recorded in the `mitigation_actions` table (`src_ip`, `status`: `pending`/`confirmed`/`undone`/`expired`, `reason`, `expires_at`) for audit and rollback. See [doc/architecture.md](doc/architecture.md#guardian-auto-response-layer-srcguardian) and [wiki/Deployment.md](wiki/Deployment.md#guardian-setup) for the full design and setup guide.

### SIEM Integration

Pre-built integration templates live in `siem/`:

| Platform | Files | Method |
|---|---|---|
| **Splunk** | `siem/splunk/inputs.conf`, `props.conf`, `savedsearches.conf` | HEC push via `WEBHOOK_URLS` or HTTP poll |
| **Elastic / OpenSearch** | `siem/elastic/index_template.json`, `logstash_cnds.conf`, `filebeat_cnds.yml` | Logstash poll/webhook, Filebeat log tail |
| **Syslog / CEF** (QRadar, ArcSight, Sentinel) | `siem/syslog/forwarder.py` | Standalone CEF forwarder over UDP/TCP |

Quick start:
```bash
# Push alerts to Splunk HEC
WEBHOOK_URLS=https://splunk.example.com:8088/services/collector/event

# Or run the CEF syslog forwarder
python siem/syslog/forwarder.py --syslog-host 10.0.0.50 --syslog-port 514
```

See `siem/README.md` for full setup instructions.

### MCP Server — Conversational Triage (optional)

CNDS exposes its alert store to [Model Context Protocol](https://modelcontextprotocol.io) clients — Claude Code, Claude Desktop, or any MCP-compatible agent — through a **read-only** server (`src/mcp_server/`). Instead of paging through alert JSON, an analyst asks *"why did alert 431 fire, and has this host done it before?"*

The target is **triage, not detection**: CNDS is already five AI engines, and no LLM can sit on a hot path where flows expire against a 20,000-packet queue. What is actually starved is human judgement — `adaptive_weights` does nothing until 100 alerts are acknowledged, and every Guardian block silently rolls back because nobody confirms it.

| Tool | Returns |
|---|---|
| `list_alerts` | Alerts newest first; filters for severity, IP, ack state, attack type, min score, time window |
| `get_alert` | One alert in full: per-engine scores, rules, payload matches, MITRE, GeoIP, JA3, linked Guardian action |
| `get_ip_profile` | Aggregate history for a source IP: totals, breakdowns, top rules/ports/JA3, score stats, prior acknowledgements, mitigation history, and the policy in force for it |
| `alert_trends` | Counts bucketed by hour/day, split by severity |
| `get_stats` | Totals, unacknowledged count, per-severity breakdown |
| `list_incidents` | Correlated incidents with linked alert counts |
| `list_mitigation_actions` | Guardian audit trail: what was blocked, why, and whether it is pending/confirmed/undone/expired |
| `list_suppression_rules` | Active suppressions — why an expected alert may be missing |
| `get_detection_config` | Thresholds, engine weights, critical rules, Guardian policy, IP lists (no credentials) |

Three structural guarantees, each covered by tests:

- **Read-only at the engine level**, not by convention — `PRAGMA query_only=ON` on SQLite, `SET TRANSACTION READ ONLY` on PostgreSQL. A future coding mistake cannot corrupt the alert store.
- **No enforcement tools.** There is deliberately no `block_ip`/`unblock_ip`/`acknowledge`. The Guardian remains the sole, deterministic, auditable actuator; the agent explains and recommends. Swapping it for a non-deterministic LLM would be a security regression.
- **Attacker-influenced fields are bounded and tagged.** Once alert data reaches an LLM, the network becomes an input channel to the agent. `src_ip`, `ja3_string`, `attack_type` and free text are length-bounded, stripped of control characters, syntax-checked and marked in `_untrusted_fields`. Raw payload bytes are never persisted, so the surface is narrow by construction.

```bash
pip install -r requirements-mcp.txt     # protocol SDK only
python -m src.mcp_server                # stdio transport; logs to stderr
```

Register it with a client (use an **absolute** DB path so the working directory cannot change which database is read):

```json
{
  "mcpServers": {
    "cnds": {
      "command": "/path/to/cnds/venv/bin/python",
      "args": ["-m", "src.mcp_server"],
      "cwd": "/path/to/cnds",
      "env": { "DATABASE_URL": "sqlite+aiosqlite:////path/to/cnds/cnds.db" }
    }
  }
}
```

**No authentication:** the client spawns the server as a subprocess and it inherits the OS user's privileges. It is an operator-local tool — do not expose it over a network transport; the DB file permissions are the access-control boundary.

See [`doc/mcp-server.md`](doc/mcp-server.md) for the full tool reference, security model, known limitations (the DNS log and threat-intel sets live in the detector's memory, so they are not reachable from a separate process) and the phase 2/3 roadmap.

### Triage Agent — Phase 2 (optional)

`python -m src.triage` is an out-of-process agent that annotates unacknowledged high-severity alerts with an **advisory** verdict (`likely_malicious` / `likely_benign` / `needs_human`), evidence, confidence and a recommendation for the analyst. It runs Claude through `claude -p` with structured output, **no built-in tools** and, in agent mode, only the read-only `cnds` MCP server. It writes one append-only table, `triage_annotations`; it never acknowledges, blocks, unblocks or suppresses. Deterministic guards override the model (confidence floor, no block recommendation without a Guardian action, Guardian whitelist), and a per-call and per-day spend cap bounds cost. `get_alert` shows the latest annotation as `agent_triage`, marked advisory.

```bash
ANTHROPIC_API_KEY=... python -m src.triage --once     # one pass (cron/Jenkins)
python -m src.triage --dry-run                        # pipeline check, no model call
python scripts/eval_triage.py                         # agreement with your [tp]/[fp] labels
```

See [`doc/triage-agent.md`](doc/triage-agent.md) for the design, threat model, guards and evaluation.

---

## Quick Start

### 1. Install

```bash
git clone https://github.com/RobertoDeLaCamara/Cognitive-Intrusion-Detection-System.git
cd Cognitive-Intrusion-Detection-System
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
pip install torch --index-url https://download.pytorch.org/whl/cpu   # optional: FT-Transformer, LSTM, baseline engine
cp .env.example .env
```

`torch` is deliberately not in `requirements.txt`. The Dockerfile installs `torch==2.13.0+cpu` wheels from hashed lock files in three layers (torch, numeric stack, everything else): `requirements-lock-{torch,sci,rest}-<arch>.txt`. They are split from `requirements-lock-<arch>.txt` by `scripts/split_lock.py`; regenerate all of them with `scripts/lock_requirements.sh` and do not edit them by hand. The same script writes `requirements-lock-dashboard.txt`, the hashed lock of the `dashboard` stage. Without it the FT-Transformer, LSTM and baseline engines report unavailable and are skipped. The Docker image uses Python 3.11 (`python:3.11-slim`); the dev venv in this checkout runs 3.12.

### 2. Add models

The supervised engine selects one of two checkpoints automatically:

1. **Preferred — Unified FT-Transformer** (`models/unified/unified_ft_transformer.pt`, ~6.5 MB, gitignored). Trained on UNSW-NB15 and registered in MLflow as `ml-ids-unified-ft-transformer/1`. Loads from MLflow first, falls back to the local file. See [`doc/UNIFIED_FT_LIVE_RUNBOOK.md`](doc/UNIFIED_FT_LIVE_RUNBOOK.md) for the full setup and live test runbook.
2. **Fallback — Random Forest lite** (`models/rf_lite_model.joblib`, 1.6 MB, committed). Activates automatically if no FT-T checkpoint is present. Provides functional detection (91 % accuracy on CIC-UNSW-NB15) out of the box.

```bash
# Pull the unified FT-Transformer (recommended) — copy from ML-IDS or download from MLflow
mkdir -p models/unified
cp /path/to/ML-IDS/models/unified/unified_ft_transformer.pt  models/unified/
cp /path/to/ML-IDS/models/unified/unified_scaler.pkl         models/unified/
cp /path/to/ML-IDS/models/unified/unified_metadata.json      models/unified/

# OR train the legacy full Random Forest (requires CIC-UNSW-NB15 dataset, ~24s)
python scripts/train_rf.py --data-dir /path/to/CIC-UNSW-NB15

# Isolation Forest + scaler (optional)
cp /path/to/isolation_forest.joblib       models/
cp /path/to/if_scaler.joblib              models/

# LSTM Autoencoder (optional)
cp /path/to/lstm_autoencoder.pt           models/
cp /path/to/lstm_config.json              models/   # tracked in git
```

CNDS works with any subset of models — missing engines are gracefully skipped.

#### What ships in the Docker image

The `Dockerfile` build context includes (via `.dockerignore` allow-rules):

| File | When | Purpose |
|---|---|---|
| `models/rf_lite_model.joblib` | Always (committed) | RF fallback — keeps the supervised slot active even with no MLflow and no FT checkpoint |
| `models/unified/unified_ft_transformer.pt` | If present on the build host | Preferred FT-Transformer; loads ahead of the RF fallback |
| `models/unified/unified_scaler.pkl` | Same | StandardScaler matched to the FT checkpoint |
| `models/unified/unified_metadata.json` | Same | Feature names + class metadata |
| `models/lstm_config.json` | Always (committed) | LSTM architecture config (model weights are pulled at runtime) |

Behaviour matrix at runtime:

| Scenario | Supervised engine |
|---|---|
| No MLflow, no `models/unified/` on the build host | Random Forest lite (bundled) |
| No MLflow, `models/unified/` populated at build | FT-Transformer (loaded from local checkpoint) |
| MLflow reachable from the container | FT-Transformer (loaded from `models:/ml-ids-unified-ft-transformer/<latest>`); local files are still a hot fallback if the registry call fails |

### 3. Run

```bash
# Packet capture + detection (requires root for raw sockets)
sudo venv/bin/python main.py

# Specify network interface
sudo venv/bin/python main.py --iface eth0

# Capture + REST API on :8000
sudo venv/bin/python main.py --api

# API only — no live capture (useful for testing)
uvicorn src.api.main:app --host 0.0.0.0 --port 8000

# Stop automatically after N seconds
sudo venv/bin/python main.py --duration 60

# Docker Compose (postgres + api + detector; the dashboard is opt-in)
# POSTGRES_PASSWORD must be set in .env — compose refuses to start without it.
# api and detector both write to the same PostgreSQL service (the compose file
# overrides DATABASE_URL for them); SQLite is not used in this topology.
docker-compose up -d
# API:       http://localhost:8000
docker-compose --profile dashboard up -d    # adds the Streamlit dashboard
# Dashboard: http://localhost:8501
docker-compose --profile demo up demo-seed  # optional one-shot synthetic data
```

`main.py --api` always serves on `0.0.0.0:8000`; `API_HOST` / `API_PORT` are defined in `src/config.py` but are not read by `main.py` or by the Dockerfile `CMD`, so change the port with the uvicorn `--port` flag or the compose port mapping.

---

## REST API

Base URL: `http://localhost:8000`

| Endpoint | Method | Description |
|---|---|---|
| `/health` | GET | Engine availability + capture stats |
| `/api/predict` | POST | Run the supervised, Isolation Forest, LSTM and rules engines on supplied features (not the baseline engine or threat intel) |
| `/api/alerts` | GET | List alerts (filter: `severity`, `src_ip`, `acknowledged`, `start`, `end`, `hours`; paging: `limit` ≤ 500, `offset`) |
| `/api/alerts/export` | GET | Export alerts as CSV/JSON (filter: `format`, `severity`, `src_ip`, `hours`, `limit` ≤ 10000) — requires `admin` or `analyst` when JWT is on |
| `/api/alerts/trends` | GET | Alert counts bucketed by hour/day (filter: `hours` 1–168, `bucket`) |
| `/api/alerts/{alert_id}` | GET | Get single alert by ID, including its stored feature vectors |
| `/api/alerts/{alert_id}` | PATCH | Acknowledge alert, label it `tp`/`fp`/`unknown`, add notes, link to incident |
| `/api/incidents` | GET / POST | Incident management (POST requires admin/analyst) |
| `/api/incidents/{incident_id}` | PATCH | Update status (forward only), notes or assignee (requires admin/analyst) |
| `/api/stats` | GET | Alert counts grouped by severity |
| `/api/suppression-rules` | GET / POST | List or create suppression rules (POST requires admin/analyst) |
| `/api/suppression-rules/{rule_id}` | DELETE | Remove a suppression rule (requires admin) |
| `/api/adaptive-weights` | GET | Compute adaptive engine weights from feedback |
| `/api/engines` | GET | Registered engines with `enabled`, configured `weight` and `adaptive_weight` (admin, analyst or viewer when JWT is on) |
| `/api/assets` | GET | Network asset inventory of LAN hosts: classification, `is_new`, alert count, risk score (filter: `classification` = `server`/`workstation`/`iot`/`unknown`; paging: `limit` 1–500, default 50, `offset`) |
| `/api/drift-status` | GET | Live-vs-training flow-feature drift: `status` (`ok`, `warming_up`, `no_baseline`, `disabled`), thresholds and the drift report |
| `/api/feedback-stats` | GET | Counts of analyst feedback labels (`tp`/`fp`/`unknown`) |
| `/api/feedback-export` | GET | Labelled alerts as a training CSV in the 76-feature schema (`limit` 1–100000, default 10000; requires `analyst` or `admin`) |
| `/api/baseline/status` | GET | Unsupervised baseline collector, trigger progress, engine info, drift (any role when JWT is on) |
| `/api/baseline/windows` | GET | History of trained baseline windows (`limit` 1–20) |
| `/api/dns-log` | GET | DNS query logs (filter: `src_ip`) |
| `/api/auth/token` | POST | Issue JWT token from a JSON body `{"username", "password"}` (501 unless `JWT_SECRET` is set) |
| `/api/auth/users` | GET / POST | User management (requires admin) |
| `/api/auth/users/{user_id}` | DELETE | Delete user (requires admin) |
| `/ws/alerts` | WebSocket | Real-time alert stream (`?token=JWT` with JWT; `X-API-Key` header or `?key=` with `API_KEY` only) |
| `/metrics` | GET | Prometheus metrics (when `PROMETHEUS_ENABLED=true`) |
| `/docs` | GET | Swagger UI (auto-generated) |

**Time filters on `GET /api/alerts`.** `start` / `end` are inclusive ISO 8601 bounds (naive values are read as UTC; `start` after `end` returns 422). `hours` is the "last N hours" shorthand and must be between 1 and 87600 (10 years); larger values return 422 instead of a 500. The same `hours` bound applies to `/api/alerts/export`, which has no `start`/`end`. When several time filters are given they all apply (AND). See [ADR 0001](docs/adr/0001-date-range-filter-get-api-alerts.md) and [ADR 0002](docs/adr/0002-bound-hours-get-api-alerts-api-alerts.md).

**Authentication.** The API refuses to start unless `API_KEY` or `JWT_SECRET` is set, or `AUTH_DISABLED=true` (lab use only; it logs a warning). `API_KEY` adds a legacy `X-API-Key` header check on every route except `/health`, `/docs`, `/openapi.json`, `/metrics` and `/api/auth/token` (`/api/auth/users*` is also left to the JWT role check when `JWT_SECRET` is set; with the key alone it needs the key; `/ws/alerts` is a WebSocket and checks the credential in its own handler: the key via `X-API-Key` or `?key=` in key-only mode). `JWT_SECRET` turns on `Authorization: Bearer` checks with roles on every route except `/health`, `/metrics` and `/api/auth/token`: reads need `viewer`, `analyst` or `admin`; writes (`PATCH /api/alerts/{id}`, `POST /api/predict`, incident and suppression-rule creation, export) need `analyst` or `admin`; deleting rules and managing users need `admin`. The `/ws/alerts` token is the only accepted WebSocket credential when JWT is on. An `API_KEY` caller is treated as admin-equivalent. The dashboard authenticates with `CNDS_API_KEY` or `CNDS_API_USER` / `CNDS_API_PASSWORD`.

### Example: manual prediction

```bash
curl -X POST http://localhost:8000/api/predict \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "192.168.1.50",
    "dst_ip": "10.0.0.1",
    "dst_port": 80,
    "protocol": 6,
    "host_features": [45.2, 5200.0, 115.0, 800.0, 452, 52000,
                      0.02, 0.005, 12.0, 10.0, 0.9, 0.1, 0.0,
                      3.0, 0.2, 3.5, 80.0, 200.0]
  }'
```

### Example: list high-severity alerts

```bash
curl "http://localhost:8000/api/alerts?severity=high&limit=20"
```

### Example: export alerts as CSV

```bash
curl "http://localhost:8000/api/alerts/export?format=csv&severity=high&hours=24" -o alerts.csv
```

### Example: PCAP replay for model evaluation

```bash
python scripts/pcap_replay.py data/test.pcap --labels data/labels.csv --output results.json
# or with attacker/time-window ground truth and a per-class Markdown report
python scripts/pcap_replay.py capture.pcap --attacks attacks.csv --report report.md
# one CSV row per flow (scores, rules, Hopfield novelty; + 76 features with --flows-features)
python scripts/pcap_replay.py capture.pcap --attacks attacks.csv --flows-csv flows.csv
```

See [`wiki/Evaluation.md`](wiki/Evaluation.md) for how to measure recall per attack class, what the replay does not cover, and the synthetic suite (`scripts/make_labelled_pcap.py`).

---

## Database Migrations

CNDS uses [Alembic](https://alembic.sqlalchemy.org/) for schema versioning. On startup, the API automatically runs pending migrations (falling back to `create_all` for in-memory test databases). If a migration fails on a database that already carries an Alembic revision, the API logs the error and refuses to start, so it never serves on a schema that is behind the code (ADR 0004). A database whose tables were created by `create_all` (for example by the detector, before the API ever ran) has no revision: there the API still starts, logs an error and asks you to adopt the database with `alembic stamp <revision>`.

```bash
# Generate a new migration after changing models
alembic revision --autogenerate -m "describe your change"

# Apply all pending migrations
alembic upgrade head

# Downgrade one step
alembic downgrade -1

# View current revision
alembic current
```

Migration files live in `alembic/versions/` and are tracked in git.

---

## Testing

```bash
# Run all tests
pytest tests/ -v

# With coverage report
pytest tests/ --cov=src --cov-report=term-missing

# Single module
pytest tests/test_flow_extractor.py -v
```

---

## Configuration

Copy `.env.example` to `.env` and adjust as needed.

**Where `.env` is read.** `docker-compose.yml` loads `.env.example` and then `.env` as `env_file` for `api`, `detector` and `demo-seed`. The Python code itself does not load `.env` (there is no `python-dotenv` call in `src/`), so for a bare `main.py` / `uvicorn` run export the variables yourself (`uvicorn ... --env-file .env` works for the API-only command; for `sudo main.py` use `set -a; . ./.env; set +a; sudo -E venv/bin/python main.py`). Because compose loads `.env.example` first, the containers run with the weights written there (supervised 0.40, iforest 0.10, lstm 0.00, rules 0.20, baseline 0.30) unless `.env` overrides them; the table below lists the defaults of `src/config.py`, which apply to bare runs.

**Note:** Configuration is validated on startup. Invalid settings (e.g., weights not summing to 1.0) will cause a `ConfigurationError`.

| Variable | Default | Description |
|---|---|---|
| `CAPTURE_INTERFACE` | auto | Network interface (e.g. `eth0`) |
| `PACKET_WORKERS` | `4` | Async worker threads |
| `PACKET_QUEUE_SIZE` | `20000` | Internal packet queue size |
| `FLOW_TIMEOUT` | `120` | Seconds before idle flow is flushed |
| `MAX_ACTIVE_FLOWS` | `50000` | Max simultaneous tracked flows |
| `ACTIVE_IDLE_THRESH` | `1.0` | Seconds of inactivity to mark a flow idle |
| `HOST_WINDOW_SIZE` | `100` | Packet history window per IP for host features |
| `MAX_TRACKED_IPS` | `5000` | Max IPs tracked by host extractor / LSTM buffers |
| `MIN_PACKETS_FOR_ML` | `10` | Reserved — defined in `src/config.py` and reported by the MCP `get_detection_config` tool, but not read by the detection code |
| `ENSEMBLE_THRESHOLD` | `0.55` | Score above which an alert fires |
| `WEIGHT_SUPERVISED` | `0.30` | Supervised engine weight |
| `WEIGHT_IFOREST` | `0.20` | Isolation Forest weight |
| `WEIGHT_LSTM` | `0.10` | LSTM weight |
| `WEIGHT_RULES` | `0.25` | Rules weight (high on purpose — see Detection Engines) |
| `WEIGHT_BASELINE` | `0.15` | Unsupervised baseline engine weight |
| `LARGE_PAYLOAD_BYTES` | `10000` | Forward payload size (bytes) that triggers the large-payload rule |
| `MAX_PAYLOAD_SAMPLES` | `50` | Max payload samples stored per flow for feature extraction |
| `PAYLOAD_SAMPLE_BYTES` | `4096` | Max bytes kept per payload sample |
| `RATE_SPIKE_MULTIPLIER` | `2.0` | Reserved — no rate-spike rule exists in `src/engines/rules.py`; the value is only imported and reported |
| `ICMP_FLOOD_THRESHOLD` | `50` | ICMP packet count that triggers flood rule |
| `PORT_SCAN_THRESHOLD` | `20` | SYN count threshold for scan detection |
| `ALERT_COOLDOWN_SECS` | `60` | Reserved — only reported by `get_detection_config`; duplicate suppression is `DEDUP_WINDOW_SECS` |
| `DEDUP_WINDOW_SECS` | `300` | Alert deduplication window per `(src_ip, attack_type, triggered rules)` (seconds), applied by the capture pipeline and `/api/predict` |
| `MODELS_DIR` | `models` | Directory containing model files |
| `RF_MODEL_FILE` | `rf_model.joblib` | Full RF model (gitignored, fallback only) |
| `RF_LITE_MODEL_FILE` | `rf_lite_model.joblib` | Bundled lite RF model (committed, second-tier fallback) |
| `FT_MODEL_FILE` | `unified/unified_ft_transformer.pt` | FT-Transformer checkpoint (gitignored, preferred) |
| `FT_SCALER_FILE` | `unified/unified_scaler.pkl` | StandardScaler matched to the FT checkpoint |
| `FT_USE_GPU` | `false` | Run FT-T inference on CUDA when available |
| `FT_NPU_URL` | _(empty)_ | Optional HTTP NPU offload server (e.g. `http://<host>:8090` exposing `/health` and `/v1/cnds/predict`); probes on startup and falls back to local PyTorch if unreachable. Hopfield novelty stays off in NPU mode |
| `HOPFIELD_NOVELTY_ENABLED` | `true` | Shadow-mode Hopfield novelty score over FT-Transformer CLS embeddings (`novelty=` on alerts, never weighted in the ensemble); inert if prototype file is missing or mismatched |
| `HOPFIELD_PROTOTYPES_FILE` | `unified/she_prototypes.npz` | Prototype matrix relative to `MODELS_DIR` (fit with `scripts/fit_hopfield_prototypes.py`) |
| `MODEL_INTEGRITY_MODE` | `auto` | SHA-256 check of pickle model files before `joblib.load`: `auto` enforces when manifest exists (warns once if missing), `enforce` refuses without manifest match, `off` disables |
| `MODEL_MANIFEST_PATH` | `<MODELS_DIR>/MANIFEST.sha256` | SHA-256 manifest generated by `python scripts/model_manifest.py write` |
| `MLFLOW_FT_REGISTRY_NAME` | `ml-ids-unified-ft-transformer` | MLflow registered model name to load FT from |
| `MLFLOW_FT_STAGE` | `None` | MLflow stage to pin (default = latest version) |
| `IF_CONTAMINATION`, `IF_N_ESTIMATORS`, `IF_MIN_SAMPLES`, `IF_TRAINING_STATUS_FILE` | `0.05`, `200`, `100`, `/tmp/cnds_if_training_status.json` | Reserved — defined in `src/config.py` but not read; the baseline `WindowTrainer` uses its own constructor defaults (contamination 0.01, 200 estimators) |
| `IF_MODEL_FILE` | `isolation_forest.joblib` | Isolation Forest model filename |
| `IF_SCALER_FILE` | `if_scaler.joblib` | IF scaler filename |
| `LSTM_MODEL_FILE` | `lstm_autoencoder.pt` | LSTM model filename |
| `LSTM_CONFIG_FILE` | `lstm_config.json` | LSTM config filename |
| `DATABASE_URL` | `sqlite+aiosqlite:///./cnds.db` | SQLite or PostgreSQL URL |
| `API_HOST` | `0.0.0.0` | Reserved — not read by `main.py`, uvicorn or the Dockerfile (bind is fixed to `0.0.0.0:8000`) |
| `API_PORT` | `8000` | Reserved — see `API_HOST` |
| `API_KEY` | _(empty)_ | API key (`X-API-Key`); the API refuses to start if neither this nor `JWT_SECRET` is set, unless `AUTH_DISABLED=true` |
| `AUTH_DISABLED` | `false` | Only `true` runs the API without auth (logs a warning); lab/local use only |
| `CORS_ORIGINS` | _(empty)_ | Comma-separated allowed origins; defaults to `http://localhost:3000` |
| `ATTACK_TYPE_WEIGHTS` | `{}` | JSON: per-attack-type engine weight overrides |
| `CALIBRATION_TEMPERATURE` | `1.0` | Platt scaling temperature in (0, 10] (>1 softer, <1 sharper) |
| `CRITICAL_RULES` | `payload:sql_injection,payload:command_injection,payload:log4j,payload:shellshock,payload:xss,payload:path_traversal,malicious_ja3,syn_scan,port_scan,brute_force,dns_burst` | Comma-separated rule names that force `is_anomaly` and score 1.0 regardless of the weighted blend |
| `HOST_SCAN_PORTS` | `15` | `port_scan`: distinct destination ports of one target that one source must start TCP connections to within `HOST_SCAN_WINDOW_SECS`; `0` disables the rule |
| `HOST_SCAN_WINDOW_SECS` | `60` | `port_scan`: sliding window (seconds) |
| `HOST_SCAN_ALLOWLIST` | _(empty)_ | `port_scan`: comma-separated source IPs that are never flagged (monitoring probes, your own scanners) |
| `HOST_BRUTE_CONNS` | `15` | `brute_force`: distinct TCP connections (distinct source ports) from one source to one watched service port within `HOST_BRUTE_WINDOW_SECS`; `0` disables the rule |
| `HOST_BRUTE_WINDOW_SECS` | `60` | `brute_force`: sliding window (seconds) |
| `HOST_BRUTE_PORTS` | `21,22,23,445,3389,5900` | `brute_force`: service ports watched (add `2222`, `2223`... for SSH on other ports) |
| `HOST_BRUTE_ALLOWLIST` | _(empty)_ | `brute_force`: comma-separated source IPs that are never flagged (Ansible, backup jobs) |
| `HOST_DNS_QNAMES` | `40` | `dns_burst`: distinct query names under one parent domain (last two labels) that one source must ask one resolver for within `HOST_DNS_WINDOW_SECS`; `0` disables the rule |
| `HOST_DNS_WINDOW_SECS` | `10` | `dns_burst`: sliding window (seconds) |
| `HOST_DNS_ALLOWLIST` | _(empty)_ | `dns_burst`: comma-separated source IPs that are never flagged (a forwarding resolver, a crawler) |
| `TRUSTED_OUTBOUND` | `{}` | JSON `{"<src_ip>": ["domain.suffix", ...]}`; flows from that IP to a reverse-resolved matching host skip detection (capture pipeline only) |
| `FT_TEMPERATURE` | `2.0` | Logit temperature for the FT-Transformer softmax, range [0.1, 10]; `1.0` disables scaling |
| `MLFLOW_TRACKING_URI` | `http://your-mlflow-host:5050` | MLflow server URL; empty disables MLflow |
| `MLFLOW_REGISTRY_NAME` | `cnds` | MLflow model registry name |
| `AWS_ACCESS_KEY_ID` | — | S3-compatible storage access key for MLflow artifact store |
| `AWS_SECRET_ACCESS_KEY` | — | S3-compatible storage secret key for MLflow artifact store |
| `MLFLOW_S3_ENDPOINT_URL` | `http://your-minio-host:9000` | S3-compatible storage S3 endpoint for MLflow artifacts |
| `JWT_SECRET` | _(empty)_ | JWT signing secret; if empty, `API_KEY` or `AUTH_DISABLED=true` is required |
| `JWT_ALGORITHM` | `HS256` | JWT signing algorithm |
| `JWT_EXPIRE_MINUTES` | `60` | JWT token expiry (minutes) |
| `CNDS_API_KEY` | _(empty)_ | Dashboard only: API key it sends as `X-API-Key` (compose passes `API_KEY`) |
| `CNDS_API_USER` / `CNDS_API_PASSWORD` | _(empty)_ | Dashboard only: account it logs in with when JWT is enabled; needs the `analyst` or `admin` role to acknowledge alerts, `viewer` is enough to read |
| `BASELINE_MIN_VECTORS` | `50000` | Baseline training trigger: minimum feature vectors in the window |
| `BASELINE_MIN_SRC_IPS` | `20` | Baseline training trigger: minimum distinct source IPs |
| `BASELINE_MIN_ELAPSED_SECS` | `1800` | Baseline training trigger: minimum seconds since the window started |
| `BASELINE_MIN_PORT_ENTROPY` | `2.5` | Baseline training trigger: minimum destination-port Shannon entropy (bits) |
| `BASELINE_EXCLUDE_SOURCES` | *(empty)* | Comma-separated IPs/CIDRs whose flows (as source **or** destination) never enter a baseline training window: red-team attackers, your own scanners. Their flows are still scored and can still alert. The skipped count appears as `excluded=` in `baseline_progress` |
| `BASELINE_THRESHOLD_MAX_RATIO` | `3.0` | Stability gate: a trained window is not promoted when its LSTM threshold is more than this factor above/below the median of the last accepted windows (`0` disables) |
| `BASELINE_THRESHOLD_REF_WINDOWS` | `5` | Stability gate: how many accepted thresholds the median is taken over (in-process, reset on restart) |
| `BASELINE_MAX_CONSECUTIVE_REJECTS` | `3` | Stability gate: after this many rejections in a row the new level is accepted as a regime change |
| `DRIFT_ENABLED` | `true` | Track live-vs-training flow-feature drift (`GET /api/drift-status`); `DRIFT_WINDOW_FLOWS`, `DRIFT_MIN_FLOWS` (default 200: flows before a partial window is reported), `DRIFT_FEATURE_Z`, `DRIFT_WARN_FRACTION`, `DRIFT_CRIT_FRACTION` tune it |
| `PROMETHEUS_ENABLED` | `false` | Enable Prometheus metrics at `/metrics` |
| `METRICS_TOKEN` | _(empty)_ | When set, `/metrics` requires `Authorization: Bearer <token>`; empty keeps it public |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | _(empty)_ | OpenTelemetry OTLP endpoint |
| `GEOIP_DB_PATH` | _(empty)_ | Path to GeoLite2-City.mmdb; empty disables GeoIP |
| `CORRELATION_WINDOW_SECS` | `300` | Time window for alert correlation (seconds) |
| `CORRELATION_THRESHOLD` | `5` | Alerts from same IP before auto-incident creation |
| `ASSET_INVENTORY_ENABLED` | `true` | Build the LAN asset inventory from completed flows (`GET /api/assets`) |
| `ASSET_FLUSH_SECS` | `60` | Interval (seconds) to flush in-memory asset counters into `host_profiles` |
| `FEEDBACK_RETRAIN_THRESHOLD` | `500` | Labelled (`tp`/`fp`) alerts after which `GET /api/feedback-stats` reports `retrain_ready`; retraining itself is manual |
| `ADAPTIVE_WEIGHTS_ENABLED` | `false` | Enable adaptive engine weight computation |
| `ADAPTIVE_MIN_SAMPLES` | `100` | Min acknowledged alerts before adapting weights |
| `WEBHOOK_URLS` | _(empty)_ | Comma-separated webhook/Slack notification URLs |
| `NOTIFY_MIN_SEVERITY` | `high` | Minimum severity to trigger webhook notification |
| `NTFY_URL` | _(empty)_ | Base URL of an [ntfy](https://ntfy.sh) server (e.g. `http://192.168.1.189:2586`); empty disables the ntfy channel |
| `NTFY_TOPIC` | `cnds` | ntfy topic alerts are published to |
| `NTFY_USER` / `NTFY_PASSWORD` | _(empty)_ | HTTP basic auth for ntfy; a write-only user is enough. Ignored when `NTFY_TOKEN` is set |
| `NTFY_TOKEN` | _(empty)_ | ntfy access token, sent as `Authorization: Bearer`; takes precedence over user/password |
| `TELEGRAM_BOT_TOKEN` | _(empty)_ | Telegram bot token from @BotFather; empty disables |
| `TELEGRAM_CHAT_ID` | _(empty)_ | Telegram chat/group ID to send alerts to |
| `TELEGRAM_ALLOWED_USER_IDS` | _(empty)_ | User IDs allowed to press Confirm/Undo; empty = the private chat's own user, required for group chats |
| `RATE_LIMIT_REQUESTS` | `60` | Max API requests per window per IP |
| `RATE_LIMIT_WINDOW` | `60` | Rate limit window (seconds) |
| `DNS_LOGGING_ENABLED` | `false` | Enable DNS query logging from captured traffic |
| `CONFIDENCE_DECAY_FACTOR` | `0.9` | Score multiplier per repeat alert from same IP |
| `CONFIDENCE_DECAY_WINDOW` | `300` | Seconds to track repeat alerts for decay |
| `IP_ALLOWLIST` | _(empty)_ | Comma-separated IPs or CIDR ranges to skip detection entirely |
| `IP_BLOCKLIST` | _(empty)_ | Comma-separated IPs or CIDR ranges to auto-flag as critical |
| `LOG_FORMAT` | `text` | Log output format: `text` or `json` (structured) |
| `JA3_ENABLED` | `true` | Extract JA3 fingerprints from TLS ClientHello |
| `MALICIOUS_JA3_FILE` | _(empty)_ | Path to known-malicious JA3 hashes (one per line); empty disables |
| `BASELINE_COLLECTION_ENABLED` | `true` | Enable unsupervised baseline collection and training (read by `main.py` only; any value other than `false` keeps it on) |
| `BASELINE_LOAD_RETRY_SECS` | `300` | Background retry interval (seconds) while the baseline engine has no loaded model (e.g. MLflow unreachable at boot); `0` disables retries |
| `BASELINE_DUMP_DIR` | _(empty)_ | Optional directory to save each collected baseline window as `.npz` for offline evaluation (`scripts/eval_baseline.py`); empty disables |
| `BASELINE_DUMP_KEEP` | `48` | Number of newest window dumps retained in `BASELINE_DUMP_DIR`; `0` keeps all |
| `BASELINE_DRIFT_WARN` / `BASELINE_DRIFT_CRIT` | `0.30` / `0.60` | Drift-score thresholds for the `warning` / `critical` verdicts (below `WARN` it is `nominal`) in `/api/baseline/status` |
| `ABUSEIPDB_URL` | _(empty)_ | AbuseIPDB blacklist URL; empty disables IP feed |
| `ABUSEIPDB_API_KEY` | _(empty)_ | AbuseIPDB API key |
| `MALICIOUS_JA3_URL` | _(empty)_ | URL to fetch known-malicious JA3 hashes (one per line, or CSV with the hash first) |
| `MISP_URL` | _(empty)_ | MISP instance URL; empty disables MISP feed |
| `MISP_API_KEY` | _(empty)_ | MISP API key |
| `THREAT_INTEL_REFRESH_MINUTES` | `60` | How often to refresh threat intel feeds (minutes) |
| `GUARDIAN_ENABLED` | `false` | Master switch for the auto-response module |
| `GUARDIAN_MIN_SEVERITY` | `critical` | Minimum alert severity that triggers an auto-block |
| `GUARDIAN_ALERT_SOURCES` | `detector` | Alert sources the guardian may act on (`detector`, `api`); API-submitted alerts are ignored by default |
| `GUARDIAN_POLL_INTERVAL_SECS` | `15` | How often the guardian polls the alerts table |
| `GUARDIAN_BLOCK_MINUTES` | `30` | How long an auto-block lasts before automatic rollback |
| `GUARDIAN_WHITELIST` | `192.168.1.1,192.168.1.62` | Comma-separated IPs/CIDRs the guardian will never block — do not use a broad LAN range |
| `GUARDIAN_CIRCUIT_MAX_ACTIONS` | `5` | Max auto-blocks within the circuit-breaker window before pausing |
| `GUARDIAN_CIRCUIT_WINDOW_SECS` | `600` | Circuit-breaker window (seconds) |
| `ADGUARD_URL` | `http://192.168.1.62:8001` | AdGuard Home base URL used as the enforcement backend |
| `ADGUARD_USERNAME` | _(empty)_ | AdGuard Home basic-auth username |
| `ADGUARD_PASSWORD` | _(empty)_ | AdGuard Home basic-auth password |
| `TRIAGE_MODE` | `workflow` | `workflow` (context in the prompt, no tools) or `agent` (read-only `cnds` MCP tools) |
| `TRIAGE_MIN_SEVERITY` | `high` | Lowest severity the triage agent annotates |
| `TRIAGE_LOOKBACK_HOURS` | `24` | How far back the triage agent looks for unannotated alerts |
| `TRIAGE_BATCH_SIZE` | `10` | Alerts per run |
| `TRIAGE_MIN_CONFIDENCE` | `0.6` | Below this the stored verdict becomes `needs_human` |
| `TRIAGE_DAILY_BUDGET_USD` / `TRIAGE_MAX_USD_PER_ALERT` | `2.0` / `0.25` | Rolling 24 h and per-alert spend caps |
| `TRIAGE_MAX_TURNS` / `TRIAGE_TIMEOUT_SECS` | `8` / `180` | Per-call limits |
| `TRIAGE_POLL_INTERVAL_SECS` | `300` | Poll interval for `--loop` |
| `TRIAGE_CLAUDE_BIN` / `TRIAGE_CLAUDE_MODEL` | `claude` / _(empty = CLI default)_ | Claude CLI binary and model |
| `TRIAGE_CLAUDE_BARE` | `true` | Pass `--bare` (needs `ANTHROPIC_API_KEY`); `false` uses the CLI's own login |
| `TRIAGE_MCP_CONFIG` | _(empty)_ | Agent mode only: MCP config JSON registering the read-only `cnds` server |
| `POSTGRES_PASSWORD` | _(required for compose)_ | Read by `docker-compose.yml` only; compose refuses to start without it |
| `CNDS_API_URL` | `http://localhost:8000` | Read by `dashboard/app.py` (set to `http://api:8000` by compose) |
| `LOG_EXPLORE_URL` | _(empty)_ | Dashboard: URL template for the log lines of a logwatch alert (e.g. Grafana Explore on Loki), with `{ip}`, `{service}`, `{from_ms}`, `{to_ms}` (alert time ± 15 min); empty = no link |

---

## Project Structure

```
├── main.py                      # Entry point: capture + CLI
├── docker-compose.yml
├── Dockerfile
├── Jenkinsfile                  # CI/CD: build → lint/security → test → SonarQube → advisory Claude PR review → push (master only)
├── sonar-project.properties
├── requirements.txt
├── requirements-mcp.txt         # Optional: MCP server SDK (src/mcp_server/)
├── .env.example
├── alembic/                     # Database migrations
│   ├── env.py                   # Alembic config wired to CNDS models
│   └── versions/                # Auto-generated migration scripts
├── scripts/
│   ├── train_rf.py                # Train the full / lite Random Forest
│   ├── retrain_with_payload.py    # Retrain RF with 86 features (76 flow + 10 payload)
│   ├── pcap_replay.py             # PCAP replay for offline threat hunting / model eval
│   ├── eval_engines.py            # Per-engine evaluation on synthetic samples
│   ├── eval_triage.py             # Triage agent agreement with analyst labels
│   ├── generate_demo_models.py    # Synthetic IF/LSTM demo models (not for production)
│   ├── demo_seed.py               # Seed demo data (compose `demo-seed` service)
│   ├── make_labelled_pcap.py      # Synthetic labelled PCAP for the replay evaluation
│   ├── eval_baseline.py           # Offline bench of the baseline models on dumped windows
│   ├── model_manifest.py          # Write / check the SHA-256 manifest of pickle models
│   ├── lock_requirements.sh       # Regenerate the hashed lock files (needs uv)
│   ├── split_lock.py              # Split each lock into the per-layer parts the Dockerfile installs
│   └── smoke_test_ft_unified.py   # Reproduce FT-Transformer F1 macro on the held-out test split
├── siem/                        # SIEM integration templates
│   ├── README.md                # Setup guide for all platforms
│   ├── splunk/
│   │   ├── inputs.conf          # HEC input configuration
│   │   ├── props.conf           # Field extraction + CIM mapping
│   │   └── savedsearches.conf   # Pre-built alert searches
│   ├── elastic/
│   │   ├── index_template.json  # Typed mappings (geo_point, nested MITRE)
│   │   ├── logstash_cnds.conf   # Logstash pipeline (poll + webhook)
│   │   └── filebeat_cnds.yml    # Filebeat log tail config
│   └── syslog/
│       └── forwarder.py         # CEF syslog forwarder (QRadar, ArcSight, Sentinel)
├── dashboard/
│   ├── app.py                   # Streamlit entry point: page setup and navigation
│   ├── api_client.py            # API client (X-API-Key or JWT login)
│   ├── data.py / common.py      # Shared helpers (filtering, KPIs, trends)
│   └── views/                   # Alerts overview, alert detail, analytics
├── models/                       # ML model files
│   ├── unified/
│   │   ├── unified_ft_transformer.pt   # Preferred supervised model (gitignored)
│   │   ├── unified_scaler.pkl          # StandardScaler matched to the FT checkpoint
│   │   └── unified_metadata.json       # Feature names, class counts, training metrics
│   ├── rf_lite_model.joblib      # Bundled lite RF (1.6MB, committed — fallback)
│   ├── rf_model.joblib           # Full RF pipeline (gitignored — fallback only)
│   ├── isolation_forest.joblib   # Isolation Forest (gitignored)
│   ├── if_scaler.joblib          # StandardScaler for IF (gitignored)
│   ├── lstm_autoencoder.pt       # LSTM Autoencoder weights (gitignored)
│   └── lstm_config.json          # LSTM architecture config (committed)
├── src/
│   ├── config.py                # All settings (env-var driven)
│   ├── pipeline.py              # Detection pipeline callback (flow → engines → alert)
│   ├── mlflow_registry.py       # Unified MLflow model registry
│   ├── timeutils.py             # utcnow(): naive-UTC helper for DateTime columns
│   ├── labels.py                # is_benign(): benign-label helper
│   ├── dedup.py                 # alert_dedup_key(): (src_ip, attack_type, triggered rules)
│   ├── failure_streak.py        # Log the first failure of a streak, then stay quiet until recovery
│   ├── model_integrity.py       # SHA-256 manifest check before loading pickle models
│   ├── version.py               # Package version
│   ├── monitoring/              # Input-feature drift monitor of the supervised model
│   ├── inventory/               # LAN asset inventory (GET /api/assets)
│   ├── logwatch/                # Log-based rules outside the ensemble (parser, engine, replay)
│   ├── triage/                  # Out-of-process advisory triage agent (python -m src.triage)
│   ├── models/
│   │   └── ft_transformer.py    # FTTransformer class + load/build helpers + UNIFIED_CLASS_LABELS
│   ├── capture/
│   │   ├── packet_capture.py    # Scapy capture + async worker queue
│   │   └── dispatcher.py        # Fan-out to feature pipelines on flow expiry
│   ├── features/
│   │   ├── flow_extractor.py    # 76 CICFlowMeter-compatible features per flow
│   │   ├── host_extractor.py    # 18 per-IP host features
│   │   ├── payload_analyzer.py  # Regex pattern matching + numeric payload features
│   │   ├── ja3.py               # JA3 TLS fingerprint extraction
│   │   ├── scan_tracker.py      # Host-level port_scan / brute_force / dns_burst trackers
│   │   ├── transformers.py      # sklearn transformers of the RF pipeline (clip, selective log1p)
│   │   └── utils.py             # Shared utilities (byte entropy, etc.)
│   ├── engines/
│   │   ├── protocol.py          # DetectionEngine interface (Protocol)
│   │   ├── registry.py          # Shared engine singletons (FT preferred, RF fallback)
│   │   ├── supervised.py        # Random Forest wrapper (legacy fallback)
│   │   ├── ft_transformer_engine.py  # FT-Transformer engine (NPU offload → MLflow → local fallback)
│   │   ├── hopfield_novelty.py  # Shadow-mode novelty score over the FT-Transformer CLS embedding
│   │   ├── isolation_forest.py  # Isolation Forest wrapper
│   │   ├── lstm_autoencoder.py  # LSTM Autoencoder wrapper
│   │   ├── baseline_engine.py   # Live-trained IF + LSTM baseline engine
│   │   ├── baseline_scoring.py  # Score formulas shared with the offline bench
│   │   ├── lstm_model.py        # LSTM Autoencoder architecture (nn.Module)
│   │   └── rules.py             # Rule-based engine (incl. JA3 rules)
│   ├── unsupervised/
│   │   ├── collector.py         # Thread-safe ring-capped feature vector buffer
│   │   ├── drift.py             # Drift score vs the last trained window
│   │   ├── triggers.py          # CompositeTrigger: four-condition window trigger
│   │   ├── window_trainer.py    # IsolationForest + LSTM Autoencoder training + MLflow logging
│   │   ├── artifact_schema.py   # Canonical MLflow artifact path constants
│   │   ├── dump.py / evaluation.py / attack_sim.py  # Window dumps and the offline evaluation bench
│   │   └── provenance.py        # ProvenanceMetadata: window statistics snapshot
│   ├── ensemble/
│   │   └── scorer.py            # Weighted confidence fusion → EnsembleResult
│   ├── enrichment/
│   │   ├── mitre.py             # MITRE ATT&CK technique mapping
│   │   ├── geoip.py             # GeoIP enrichment (MaxMind)
│   │   ├── correlation.py       # Auto-group alerts into incidents
│   │   ├── adaptive_weights.py  # Feedback-driven engine weight tuning
│   │   ├── suppression.py       # Temporary alert suppression rules
│   │   ├── notifications.py     # Webhook/Slack, Telegram and ntfy notifications
│   │   ├── confidence_decay.py  # Exponential score decay for repeat alerts
│   │   ├── ip_lists.py          # IP allowlist / blocklist
│   │   ├── threat_intel.py      # Threat intelligence feed integration (AbuseIPDB, JA3, MISP)
│   │   └── dns_logger.py        # DNS query logging from captured traffic
│   ├── guardian/                # Auto-response module (opt-in, off by default)
│   │   ├── backends.py          # MitigationBackend protocol + AdGuardBackend (DNS block)
│   │   ├── engine.py            # guardian_loop / guardian_expiry_loop background tasks
│   │   └── telegram_listener.py # Inline Confirm/Undo buttons via getUpdates long-polling
│   ├── mcp_server/              # Read-only MCP server (opt-in, separate process)
│   │   ├── db.py                # Read-only engine (PRAGMA query_only / SET TRANSACTION READ ONLY)
│   │   ├── sanitize.py          # Bound + tag attacker-influenced fields
│   │   ├── queries.py           # Async read-only query functions
│   │   ├── tools.py             # Tool schemas + dispatch (SDK-free)
│   │   └── server.py            # MCP Server + stdio transport
│   └── api/
│       ├── main.py              # FastAPI application
│       ├── models.py            # SQLAlchemy ORM (Alert, Incident, SuppressionRule, HostProfile, MitigationAction, TriageAnnotation, User)
│       ├── schemas.py           # Pydantic request/response schemas
│       ├── database.py          # Async session setup + Alembic migration at startup
│       ├── auth.py              # JWT authentication and RBAC
│       ├── metrics.py           # Prometheus metrics + OpenTelemetry
│       ├── rate_limit.py        # Per-IP rate limiting middleware
│       └── routers/
│           ├── predict.py       # POST /api/predict
│           ├── alerts.py        # Alert, incident, suppression, stats, adaptive-weights, dns-log
│           ├── auth.py          # POST /api/auth/token + user management
│           ├── baseline.py      # GET /api/baseline/{status,windows}
│           ├── drift.py / engines.py / feedback.py / assets.py  # drift-status, engines, feedback, assets
│           └── websocket.py     # WebSocket /ws/alerts
├── sandbox/                     # End-to-end test environments
│   ├── orchestrator.py          # API-level sandbox (CI + demo modes)
│   ├── README.md                # API sandbox documentation
│   ├── traffic/                 # Synthetic traffic generators (API-based)
│   ├── api_exerciser/           # REST endpoint validator
│   ├── siem_mock/               # CEF syslog receiver for integration tests
│   └── net/                     # Network-level sandbox (Docker, real packets)
│       ├── README.md            # Network sandbox full guide
│       ├── Dockerfile.client    # Home device traffic generators
│       ├── client_traffic.py    # 3 profiles: laptop, phone, smart-tv
│       ├── Dockerfile.attacker  # Attack tools (nmap, hping3, scapy)
│       ├── attacker_traffic.py  # 10 attack scenarios
│       └── adguard/conf/        # Pre-configured AdGuard Home for Guardian
└── tests/
    ├── conftest.py              # Shared fixtures (in-memory DB, mock features)
    ├── test_api.py              # API integration tests
    ├── test_auth.py             # JWT authentication and RBAC tests
    ├── test_config.py           # Configuration validation tests
    ├── test_engines.py          # Engine unit tests
    ├── test_enrichment.py       # Enrichment module tests
    ├── test_ensemble.py         # Ensemble scorer tests
    ├── test_flow_extractor.py
    ├── test_host_extractor.py
    ├── test_ja3.py              # JA3 fingerprint extraction tests
    ├── test_mitre.py            # MITRE ATT&CK mapping tests
    ├── test_payload_features.py
    ├── test_ip_lists.py          # IP allowlist/blocklist tests
    ├── test_threat_intel.py      # Threat intelligence feed tests (34 tests)
    ├── test_triage.py            # Triage agent: schema, guards, runner (26 tests)
    ├── test_pipeline.py / test_predict.py / test_suppression.py / test_correlation.py / ...   # about 60 modules; wiki/Testing.md lists them by area
    ├── test_guardian.py          # Guardian: AdGuard backend, whitelist, circuit breaker
    ├── test_mcp_server.py        # MCP server: queries, sanitisation, read-only guarantees (103 tests)
    ├── test_rules_engine.py
    ├── test_siem.py             # CEF syslog forwarder tests
    ├── test_ft_transformer_engine.py  # FT-Transformer integration tests (load + predict + dataset checks)
    ├── engines/
    │   └── test_baseline_engine.py  # BaselineEngine (28 tests)
    └── unsupervised/
        └── test_collector.py    # BaselineCollector, CompositeTrigger, ProvenanceMetadata unit tests (52 tests)
```

`pytest --collect-only -q` reports the current count (about 1,190 tests; a dozen are skipped without `torch` or dataset, and it grows with every change, so this README does not pin an exact number). `pytest.ini` deselects `slow`-marked tests (`tests/unsupervised/test_window_stability.py`), and modules that need `torch` (`test_ft_transformer_engine.py`, `test_window_stability.py`) skip themselves where it is not installed, so those add to the count where `torch` is present.

---

## Network Sandbox (Full E2E)

A Docker-based network sandbox that simulates a home LAN with real packet capture, perfect for testing the complete CNDS pipeline including Guardian auto-response.

```bash
# Start infrastructure + legitimate clients + dashboard
docker compose -f docker-compose.sandbox.yml up --build -d

# Launch the attacker (separate profile)
docker compose -f docker-compose.sandbox.yml --profile attack up -d attacker

# Access points:
#   Dashboard:   http://localhost:8501
#   API Swagger: http://localhost:8000/docs
#   AdGuard:     http://localhost:3000 (admin/sandbox123)

# Stop everything
docker compose -f docker-compose.sandbox.yml --profile attack down -v
```

The sandbox creates a `172.28.0.0/24` Docker network with 3 simulated devices (laptop, phone, smart-tv) generating realistic traffic, while an attacker container cycles through 10 attack types. The detector captures real packets with Scapy, and Guardian auto-blocks the attacker in AdGuard Home.

See [`sandbox/net/README.md`](sandbox/net/README.md) for the full topology, configuration, and troubleshooting guide.

---

## Roadmap

See the [open issues](https://github.com/RobertoDeLaCamara/Cognitive-Intrusion-Detection-System/issues) for planned features and known bugs. Contributions welcome — check [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
