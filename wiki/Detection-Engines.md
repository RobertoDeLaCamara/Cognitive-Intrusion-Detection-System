# Detection Engines

CNDS scores every expired flow with up to five engines (supervised, Isolation Forest, LSTM Autoencoder, rules, live baseline), plus external threat-intelligence lookups that boost the score. Each engine receives different feature inputs and specialises in different attack categories.

## Engine Summary

| Engine | Input | Model | Detects |
|---|---|---|---|
| Supervised (preferred) | 76 CICFlowMeter flow features | FT-Transformer (~1.6M params, Optuna-tuned, F1 macro 0.6197) | 10 attack classes: Benign, Analysis, Backdoor, DoS, Exploits, Fuzzers, Generic, Reconnaissance, Shellcode, Worms |
| Supervised (fallback) | 76 CICFlowMeter flow features (+ 10 payload features if retrained) | Random Forest (sklearn Pipeline) | Same 10 classes, used only when no FT-T checkpoint is present |
| Isolation Forest | 18 per-IP host features | IsolationForest + StandardScaler | Novel / zero-day volumetric anomalies |
| LSTM Autoencoder | 18-feature time-series per IP | PyTorch sequence autoencoder | Slow attacks, temporal behaviour drift |
| Rules | Flow metadata + payload bytes + JA3 hashes | Threshold + signature rules | ICMP floods, SYN scans, SQLi, XSS, command injection, path traversal, Log4Shell, Shellshock, large payloads, asymmetric upload, malicious TLS fingerprints |
| Baseline | 18 per-IP host features | IsolationForest + LSTM Autoencoder trained on this network's own traffic (`src/engines/baseline_engine.py`, loaded from MLflow) | Deviation from the locally learned normal; inactive until a baseline window has been trained |
| Threat intelligence | Source/destination IP, JA3 hash | AbuseIPDB / JA3 list / MISP sets (`src/enrichment/threat_intel.py`) | Not a scored engine: a hit adds +0.30 to the ensemble score |

## Engine Protocol

All ML engines implement the `DetectionEngine` protocol defined in `src/engines/protocol.py`:

```python
@runtime_checkable
class DetectionEngine(Protocol):
    @property
    def is_available(self) -> bool: ...
    def anomaly_score(self, *args, **kwargs) -> float: ...
```

- `is_available` — returns `True` when the model file is loaded and the engine is ready.
- `anomaly_score` — returns a normalised score in `[0, 1]` where higher means more anomalous.

The Rules engine has a different interface (`evaluate`) and is handled separately.

## Supervised Engine (FT-Transformer preferred, Random Forest fallback)

The supervised slot has two interchangeable implementations sharing the same
`predict()` / `anomaly_score()` interface. The registry picks
**FT-Transformer when its checkpoint is available**, otherwise falls back
to Random Forest.

### FT-Transformer (preferred)

- **Files:** `src/engines/ft_transformer_engine.py`, `src/models/ft_transformer.py`
- **Model:** `models/unified/unified_ft_transformer.pt` (or MLflow registry `ml-ids-unified-ft-transformer/<latest>`).
- **Architecture:** per-feature affine tokenizer → 3 Pre-LN Transformer encoder blocks → linear head. ~1.6M params, Optuna-tuned. See [`ML-IDS/docs/UNIFIED_MODEL_ARCHITECTURE.md`](https://github.com/RobertoDeLaCamara/ML-IDS/blob/main/docs/UNIFIED_MODEL_ARCHITECTURE.md) for diagrams.
- **Input:** 76 CICFlowMeter-compatible flow features.
- **Output:** attack type label + confidence score.
- **Detects:** 10 UNSW-NB15 classes — Benign, Analysis, Backdoor, DoS, Exploits, Fuzzers, Generic, Reconnaissance, Shellcode, Worms.
- **Test F1 macro:** 0.6197 (XGBoost baseline 0.6095, default FT-T 0.5446).

### Random Forest (fallback)

- **File:** `src/engines/supervised.py`
- **Model:** `models/rf_model.joblib` — a scikit-learn Pipeline containing preprocessing + Random Forest classifier. Bundled lite version `models/rf_lite_model.joblib` (1.6 MB) ships with the repo.
- **Input:** 76 CICFlowMeter-compatible flow features (optionally 86 if retrained with payload features via `scripts/retrain_with_payload.py`).
- **Output:** attack type label + confidence score.
- **Detects:** Same 10 classes; activates only when no FT-T checkpoint is present.

## Isolation Forest

- **File:** `src/engines/isolation_forest.py`
- **Models:** `models/isolation_forest.joblib` + `models/if_scaler.joblib`
- **Input:** 18 per-IP host features (packet rate, byte rate, port entropy, protocol distribution, etc.).
- **Output:** novelty score in [0, 1] (`1 / (1 + exp(5 * decision_function))`; higher = more anomalous).
- **Detects:** Zero-day volumetric anomalies, unusual traffic patterns that don't match any known attack signature.

## LSTM Autoencoder

- **File:** `src/engines/lstm_autoencoder.py`
- **Models:** `models/lstm_autoencoder.pt` + `models/lstm_config.json`
- **Input:** Time-series of 18 host features per IP, buffered over a sliding window of `sequence_length` vectors (20 in the bundled `lstm_config.json`).
- **Output:** Reconstruction MSE divided by the stored threshold, capped at 1.0; `0.0` until the per-IP buffer is full.
- **Skipped at weight 0:** with `WEIGHT_LSTM=0` (as in `.env.example`) and no `ATTACK_TYPE_WEIGHTS` override above 0, the engine is not run; its score is `None` and it is left out of `active_engines` and of the alert's `engine_scores`. The demo weights from `scripts/generate_demo_models.py` saturate at 1.0 on real traffic, so keep the weight at 0 unless you train the LSTM on your own data.
- **Detects:** Slow/low attacks, gradual behaviour drift, C2 beaconing, and other temporal anomalies that single-snapshot engines miss.

## Rules Engine

- **File:** `src/engines/rules.py`
- **Input:** Flow metadata, raw payload bytes, JA3 hashes.
- **Output:** List of triggered rule names + a score that is `1.0` if any rule fired, else `0.0`.
- **Rules include:**
  - `icmp_flood` — more than `ICMP_FLOOD_THRESHOLD` forward ICMP packets in the flow
  - `syn_scan` — SYN flag count above `PORT_SCAN_THRESHOLD` with fewer than 5 forward packets that carry data
  - `port_scan` — one source started TCP connections (SYN without ACK) to at least `HOST_SCAN_PORTS` distinct ports of one target within `HOST_SCAN_WINDOW_SECS`. It is decided across flows by `src/features/scan_tracker.py` (a scan is many one-packet flows, none of them unusual alone) and attached to every flow that began inside the scan interval, so each probe flow lists it. Only TCP connection starts count; sources in `HOST_SCAN_ALLOWLIST` are skipped
  - `brute_force` — one source started at least `HOST_BRUTE_CONNS` distinct TCP connections (distinct source ports, so retransmitted SYNs do not count twice) to one watched service port (`HOST_BRUTE_PORTS`: FTP, SSH, Telnet, SMB, RDP, VNC by default) within `HOST_BRUTE_WINDOW_SECS`. Decided across flows by the same tracker module as `port_scan` and attached to every login flow that began inside the burst. The traffic is encrypted, so it counts connections, not failed logins; sources in `HOST_BRUTE_ALLOWLIST` are skipped
  - `dns_burst` — one source asked one resolver for at least `HOST_DNS_QNAMES` distinct names under one parent domain (last two labels) within `HOST_DNS_WINDOW_SECS`: the shape of DNS tunneling, exfiltration and DGA probing. Same tracker module; attached to every DNS flow of that source and resolver whose activity overlaps the burst (a tunnel on one socket is one long flow). UDP queries only; sources in `HOST_DNS_ALLOWLIST` are skipped
  - `large_payload` — a forward packet larger than `LARGE_PAYLOAD_BYTES`
  - `asymmetric_upload` — more than 10 forward packets and a forward/backward byte ratio above 50
  - `payload:sql_injection`, `payload:xss`, `payload:command_injection`, `payload:path_traversal`, `payload:log4j`, `payload:shellshock` — regex signatures matched on the first 4 KB of each packet
  - `malicious_ja3` — JA3 hash matches the known-malicious list
- The rules marked in `CRITICAL_RULES` (by default the six `payload:*` rules, `malicious_ja3`, `syn_scan`, `port_scan`, `brute_force` and `dns_burst`) force an alert regardless of the weighted blend. There is no rate-spike rule.

Payload regex rules are skipped on payloads that look encrypted or compressed (#68): a TLS record header at the start of the payload, or a sample of at least 256 bytes with Shannon entropy of 7.0 bits/byte or more. This stops chance regex matches inside bulk TLS or backup transfers from raising `CRITICAL_RULES` alerts; plaintext attacks are unaffected. SSH flows are skipped too (either end on port 22, or an `SSH-` version banner seen in the flow): interactive SSH packets are encrypted but too short for the entropy check, and chance matches in them raised `CRITICAL_RULES` alerts on plain SSH sessions.

## Logwatch (log-based rules, outside the ensemble)

- **Package:** `src/logwatch/`
- **Purpose:** detect attacks on exposed services from their application logs (sign-up floods, login brute force, admin access or token creation from unknown addresses), which the packet pipeline cannot see. It has no ensemble weight and is not listed by `GET /api/engines`.
- **Parts:** `gitea.py` parses Gitea access-log lines into events; `rules.py` loads and validates the YAML rules; `engine.py` (`LogRuleEngine`) evaluates them with a sliding window per (rule, key) and a per-rule cooldown, using event time rather than the wall clock; `rules/gitea.yaml` ships nine Gitea rules, including `gitea_login_new_ip` (first successful login from an outside address, once per address, remembered across restarts); `persist.py` stores each hit as an alert with `source="logwatch"` (evidence in `payload_matches`) and calls the notification channels; `replay.py` runs log files through the rules without touching the database.
- **Safety:** the Guardian only acts on `GUARDIAN_ALERT_SOURCES` (default `detector`), so logwatch alerts never block anything.
- **Live mode:** when `LOKI_URL` is set, the API lifespan starts a watcher that polls Loki for the streams in `LOGWATCH_STREAMS`, with a per-stream cursor so restarts never double count, and raises its own alert when Loki is unreachable or a stream goes silent. Configuration and deployment: `doc/logwatch-runbook.md`. Tune thresholds with the replay tool:

```bash
zcat gitea.log.*.gz | python -m src.logwatch.replay --service gitea --tz Europe/Madrid \
    --trusted 192.168.0.0/16,172.16.0.0/12 -
```

## Graceful Degradation

CNDS works with any subset of engines. If a model file is missing, the engine reports `is_available = False` and its ensemble weight is redistributed proportionally across the active engines. This means you can run CNDS with just the rules engine (no ML models at all) and still get basic detection.
