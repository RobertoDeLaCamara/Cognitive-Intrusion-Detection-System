# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- **Optional HTTP NPU offload for the FT-Transformer (`FT_NPU_URL`).** When `FT_NPU_URL` is set to an `http://` or `https://` endpoint exposing `/health` (with the `cnds_ft_transformer` pipeline) and `/v1/cnds/predict`, `FTTransformerEngine` probes it at startup before importing PyTorch and offloads 76-feature flow scoring over HTTP, falling back to MLflow/local PyTorch if unreachable. `predict_with_novelty()` returns `(label, confidence, None)` in NPU mode since CLS embeddings stay on the server. Covered by torch-free unit tests in `tests/engines/test_ft_transformer_npu.py`.
- **A host-level `dns_burst` rule (issue #89).** DNS tunneling and exfiltration ask one resolver for many unique names under one domain; each query is a tiny UDP flow, so no rule fired and the engines stayed under the alert threshold (cnds-red-team `dns_query_burst`: 0 alerts). `DnsBurstTracker` (in `src/features/scan_tracker.py`) counts, per `(source, resolver, parent domain)`, the distinct query names in a sliding window of capture time; at `HOST_DNS_QNAMES` (40) within `HOST_DNS_WINDOW_SECS` (10 s) every DNS flow of that source and resolver overlapping the burst carries `dns_burst`. Calibrated on 47.9 days of AdGuard query log (31 LAN clients, 1.35 M queries; benign max 27, smallest red-team burst 56). Replay of campaign 8aee8327: 3 of 3 DNS burst flows tagged, 0 benign flows tagged. `HOST_DNS_ALLOWLIST` skips sources; `HOST_DNS_QNAMES=0` disables the rule. `dns_burst` is in the default `CRITICAL_RULES` and maps to MITRE T1071.004 and T1048. **Deployments that set `CRITICAL_RULES` in their `.env` must add `dns_burst` to it.**
- **`pcap_replay.py` per-flow export and Hopfield novelty.** The replay now scores flows with `predict_with_novelty` when the FT-Transformer is loaded (as the live pipeline does), so each prediction carries the novelty score, plus the flow's file, ports, protocol and start time. `--flows-csv PATH` writes one row per flow (true label, ensemble score, each engine, rules, novelty); `--flows-features` adds the 76 flow features. The report gains a novelty section: per label, the share of flows at or above the deployed threshold and at or above one suggested from the capture's benign 99th percentile, to calibrate the threshold on real traffic. The `--attacks` file for cnds-red-team campaigns comes from `cnds-red-team attacks`.
- **`BASELINE_EXCLUDE_SOURCES`: keep red-team traffic out of the baseline.** The live baseline learns what is normal from every flow it sees, so a cnds-red-team campaign (or a scanner you run yourself) against the deployment would be learnt as normal behaviour and blunt the engine for exactly the activity it should flag. Flows whose source **or** destination is in the list (IPs or CIDRs, comma-separated) now skip `BaselineCollector`: they do not count towards the trigger, the distinct-IP count or the port entropy. They are still scored by every engine and can still alert. The number skipped since start is logged as `excluded=` in `baseline_progress`; invalid entries are logged and ignored. Empty by default (no change).
- **A host-level `brute_force` rule (issue #88).** Repeated connections from one source to one service (SSH, RDP, FTP, Telnet, SMB, VNC) are many short flows, none unusual alone, and encrypted, so no rule or engine flagged them: the synthetic suite scored 0 of 40 SSH login flows. `BruteForceTracker` (in `src/features/scan_tracker.py`, which now shares one base class with `ScanTracker`) counts, per `(source, target, port)`, the distinct source ports of TCP connection starts in a sliding window of capture time, so a retransmitted SYN is not a new connection. At `HOST_BRUTE_CONNS` (15) connections within `HOST_BRUTE_WINDOW_SECS` (60 s) every login flow of the burst carries `brute_force` when it expires. Only `HOST_BRUTE_PORTS` are watched (default `21,22,23,445,3389,5900`); `HOST_BRUTE_ALLOWLIST` skips automation that opens many connections; `HOST_BRUTE_CONNS=0` disables the rule. `brute_force` is in the default `CRITICAL_RULES` and maps to MITRE T1110. Replay of the synthetic suite with the repo-only models: ssh_bruteforce 40/40, 0 of 389 benign flows flagged. Not measured on real traffic; it counts connections, not failed logins. **Deployments that set `CRITICAL_RULES` in their `.env` must add `brute_force` to it.**
- **A host-level `port_scan` rule (issue #87).** A TCP port scan is hundreds of one-packet flows to different ports, none unusual alone, so neither `syn_scan` (SYNs within one flow) nor the engines flagged it: the synthetic suite scored 0 of 200 scan flows. `src/features/scan_tracker.py` now counts, per source and target, the distinct destination ports of TCP connection starts (SYN without ACK) in a sliding window, using capture time so PCAP replay behaves like live capture. At `HOST_SCAN_PORTS` (15) ports within `HOST_SCAN_WINDOW_SECS` (60 s) the interval of the scan is remembered, and every flow that began inside it carries `port_scan` (`FlowRecord.host_hits`, read by `RulesEngine`) when it expires. `port_scan` is in the default `CRITICAL_RULES` and maps to MITRE T1046. `HOST_SCAN_ALLOWLIST` skips monitoring probes and your own scanners; `HOST_SCAN_PORTS=0` disables the rule. Replay of the synthetic suite with the repo-only models: port_scan 200/200, 0 of 389 benign flows flagged. Not measured on real traffic. Limits: TCP only, and a flow started within the window after a scan, from the same source to the same target, is tagged too. **Deployments that set `CRITICAL_RULES` in their `.env` must add `port_scan` to it.**
- **Tests for the Guardian loops and the packet capture layer.** `tests/test_guardian_loops.py` runs `guardian_loop` and `guardian_expiry_loop` against an in-memory database (block, skip conditions, circuit breaker, backend failures, expiry); `tests/test_packet_capture.py` covers the worker pool and the Scapy sniff wrapper without capturing packets. `src/guardian/engine.py` goes from 40 % to 98 % coverage and `src/capture/packet_capture.py` from 0 % to 100 %.

### Changed
- **The standalone LSTM engine is skipped when it has no weight.** With `WEIGHT_LSTM=0` (the value in `.env.example`) and no `ATTACK_TYPE_WEIGHTS` override giving it weight, the LSTM cannot change the score, but it still ran on every flow and its raw score was stored in `engine_scores`. The only weights the repo produces come from `scripts/generate_demo_models.py` (trained on random data), which saturate at 1.0 on real traffic: on raspi-189, 903 of 932 alerts showed `lstm: 1.0`, and the dashboard's "top engine" picked it. Both the capture pipeline and `POST /api/predict` now skip it (`EnsembleScorer.has_weight()`), so the key is left out of stored `engine_scores` and out of `active_engines`. Scores do not change. With a non-zero weight the behaviour is as before.
- **`models/rf_model_meta.json` describes the retrained Random Forest.** The artifact of `cnds-supervised` v1 in MLflow was lost from the S3 store, and the `rf_model.joblib` deployed next to this metadata was a 10-tree demo model, not the pipeline the file described. The RF was retrained with `scripts/train_rf.py` on the same data (447,915 rows, 10 classes) and hyperparameters (100 trees, depth 20, SMOTE), registered as `cnds-supervised` v2 in Production, and the metrics here are now those of the new model: accuracy 0.9256 (was 0.9316), precision@0.90 0.9113, recall@0.90 0.9987, F1@0.90 0.953 (was 0.9502), FP rate@0.90 0.0243 (was 0.0237). The `.joblib` itself stays out of git. The RF is only used when the FT-Transformer is unavailable.
- **Payload regex rules no longer run on SSH flows.** Interactive SSH packets are encrypted but usually shorter than the 256 bytes `looks_encrypted()` needs, so now and then a few random bytes spelled `../` or `; id ` and raised CRITICAL `payload:path_traversal` / `payload:command_injection` alerts on plain SSH sessions (seen live on raspi-189 -> raspi-62:22). The dispatcher now treats a flow as SSH when either end uses port 22 or either side sends the `SSH-` version banner (SSH on other ports, e.g. Gitea's 2223), and drops its payload matches, including any collected before the banner. The banner is missed when capture starts mid-session on a non-standard port. Flow, host and payload numeric features are unchanged.
- **`RF_SCORE_THRESHOLD` and `FT_SCORE_THRESHOLD` are removed.** They floored `anomaly_score()` of the supervised engines, which the live ensemble never calls (it scores with `predict()`), so they had no effect on alerts. The only caller, `scripts/eval_engines.py`, got scores zeroed below 0.90 (RF) or 0.50 (FT), which flattened its ROC/PR curves. `anomaly_score()` now returns `1 - P(Benign)` unfloored. Setting either variable in `.env` is harmless and ignored.
- **No path of the author's machine is left as a default.** `scripts/smoke_test_ft_unified.py` requires `--data-dir`, like `train_rf.py`. The two dataset-backed tests in `tests/test_ft_transformer_engine.py` read the dataset directory from `CNDS_TEST_DATA_DIR` and skip when it is unset; before, they ran only where the hardcoded path existed. The log hints of `SupervisedEngine` that suggest `train_rf.py` now include `--data-dir`.
- **`scripts/train_rf.py` requires `--data-dir`.** The option used to default to a path on the author's machine, so the script failed with a file-not-found error anywhere else. It is now mandatory and argparse says so. When SMOTE is requested and `imbalanced-learn` is not installed, the script exits with a message naming the package and `--no-smote` instead of an import traceback raised after the dataset has been loaded and split.
- **The API refuses to start when a migration fails (breaking).** If `alembic upgrade head` fails at startup on a database that carries an Alembic revision, `init_db()` logs CRITICAL and raises `MigrationError`: uvicorn exits non-zero instead of serving on a schema that is behind the models. Under `restart: unless-stopped` the `api` container restart-loops until the migration is fixed; the Guardian runs inside the API and stops with it, the detector keeps running. Databases without a revision (tables created by `create_all`, e.g. by the detector before the API ever ran) keep the previous fallback and are told to run `alembic stamp <revision>`. The triage agent exits on the same condition. See ADR 0004.
- **The dashboard image installs its dependencies from a hashed lock.** The `dashboard` stage used to run `pip install -r requirements-dashboard.txt` with open ranges, so Streamlit and its transitive dependencies floated on every build. On amd64 and arm64 it now installs `requirements-lock-dashboard.txt` with `pip --require-hashes --no-deps`; the lock is resolved on top of the base lock, so shared packages (pandas, numpy, requests) keep the version already in the image (`tests/test_lock_split.py` checks it). `scripts/lock_requirements.sh` regenerates it together with the base locks. Other architectures still install `requirements-dashboard.txt` unlocked.
- **CI lint covers the tests.** The Lint stage runs `ruff check src/ tests/`. The 45 findings in `tests/` are fixed (unused imports and variables); `tests/conftest.py` and `tests/unsupervised/test_window_stability.py` keep their imports after setup code on purpose and are exempt from `E402` in `ruff.toml`. `test_threat_intel_in_pipeline` now asserts that the pipeline is wired to `check_ip` instead of only importing it.
- **CI publishes the API image as `cnds` and the dashboard as `cnds-dashboard` (breaking for registry users).** The pipeline ran `docker build` without `--target`, which builds the last stage of the Dockerfile, so `192.168.1.147:5000/cnds:latest` was the dashboard image: it started Streamlit by default. Now `cnds:<tag>`/`cnds:latest` is the `base` stage (default command: the API) and `cnds-dashboard:<tag>`/`cnds-dashboard:latest` is the `dashboard` stage. A host that ran `cnds:latest` as the dashboard must switch to `cnds-dashboard:latest`. Compose deployments build their own images and are not affected.
- **The Docker image no longer ships a compiler.** On amd64 and arm64 every locked dependency installs from a prebuilt wheel, so `gcc`, `g++` and `libpcap-dev` are gone and only the `libpcap0.8` runtime library is installed. The image built by CI goes from 2.98 GB to 2.59 GB. Other architectures install `requirements.txt` unlocked and keep the toolchain.
- **CI fails below 75 % test coverage.** The Run Tests stage passes `--cov-fail-under=75` (CI measured 76 % when the gate was added). The gate is in the Jenkinsfile only: a local run without torch skips the FT-Transformer tests and measures about 74 %.
- **CI lint is now blocking.** The Jenkins Lint stage runs `ruff check src/` (pinned ruff 0.15.7, rules in the new `ruff.toml`) and fails the build on any finding; it used to run `flake8 ... || true`, which never failed. The 45 existing findings in `src/` are fixed: unused imports and variables removed, imports moved to the top of their module, `== True/False` in SQLAlchemy filters replaced by `.is_()`. No behaviour change.

### Fixed
- **torch 2.6.0 → 2.13.0 (security).** Fixes GHSA-63cw-57p8-fm3p (high: remote code execution via untrusted checkpoint files; cnds loads checkpoints from MLflow/S3) and the other torch advisories that have a fix (2.7.1–2.13.0); three low/medium advisories have no fixed version yet. Both architectures now take the CPU build from the PyTorch index: since 2.13 the PyPI aarch64 wheel depends on the CUDA stack (nvidia-*, triton, several GB). sympy 1.13.1 → 1.14.0 and setuptools come with it. Replay of cnds-red-team campaign 8aee8327 with the FT-Transformer under 2.6.0 and 2.13.0: identical supervised and ensemble scores on all 1020 flows (novelty within 1e-6), same alerts. `scripts/lock_requirements.sh` gains `UPGRADE="pkg ..."` to move only the named packages.
- **Host-level rules no longer merge separate bursts.** `port_scan` and `brute_force` remembered one activity interval per key and stretched it on any new crossing within `flag_ttl` (600 s), so two scans minutes apart became one interval and every benign flow of that source in the quiet gap was tagged. A crossing now extends the last interval only when it comes within the rule's window of its end; a later burst opens its own interval. Replay of cnds-red-team campaign 8aee8327: attack recall unchanged (port_scan 340/340, syn_flood 3/3), benign flows of the attacking host flagged 214 → 198 of 360 (the rest fall inside scan activity and are folded by live dedup).
- **A failed database migration is no longer silent.** When Alembic fails at startup the API still falls back to `create_all`, but it now logs an ERROR with the traceback and says that `create_all` does not alter existing tables, so the schema may be behind the models. A missing `alembic.ini` logs a WARNING and skips Alembic. Before, both cases fell back without a word.
- **Detection paths that stop working now say so.** Host feature extraction (without it the IsolationForest, LSTM and baseline engines do not score), the baseline collector's record parsing, the baseline metrics scrape loop and the drift block of `GET /api/baseline/status` used to swallow their errors or log them at DEBUG. They now use `src/failure_streak.py`: the first failure of a streak is a WARNING with traceback, the following ones are DEBUG, and the recovery is an INFO line, so a per-flow failure does not flood the log.
- **Background failures no longer vanish.** Six `except Exception: pass` blocks are gone. The periodic cleanup now logs a WARNING when the suppression-rule cleanup or the rate-limiter prune fails (they were DEBUG and silent). The baseline scrape thread logs a WARNING with traceback when the drift computation fails, once per failure streak instead of on every scrape. The baseline `last_reload` gauge only tolerates a malformed timestamp, and the MLflow registry step leaves a DEBUG line. The two `try` blocks around the payload regex matches were dead code (the surrounding code fails on the same input) and are removed. `ruff.toml` now selects `S110`, so a new `except Exception: pass` in `src/` fails CI.
- **SonarQube ignored the coverage report.** `coverage.xml` carried the absolute source path of the test container (`/app/src`), which the scanner could not resolve, so it dropped the coverage of every file ("Cannot resolve 101 file paths"). The new `.coveragerc` sets `relative_files = True`, so the report uses paths relative to the repo root.

## [2.0.0-rc.2] - 2026-11-06

Second pre-release. **Upgrade note:** this release adds Alembic migration `b9c0d1e2f3a4` (`suppression_rules.src_port`): recreate `api` (it applies the migration) before the detector. The Ethernet-padding fix changes flow features, so the live baseline drifts until it retrains (hourly by default). Fixes #91 (live detector silent on a raw-socket SYN flood).

### Changed
- **Baseline LSTM score no longer saturates at 1.0.** `lstm_score` was `min(error / threshold, 1)`, so every window above the p99 validation threshold scored exactly 1.0 (1 % of benign hold-out rows on the first raspi-189 windows, and every anomaly alike). It is now `r / (1 + r)` with `r = error / threshold`: 0.5 at the threshold (the convention `iforest_score` already uses), 0.67 at 2x, 0.91 at 10x, never reaching 1.0, so a strong anomaly ranks above a marginal one. **Score scale shifts:** below the threshold the score is lower than before (e.g. 0.65 used to mean 65 % of the threshold, now it means 1.86x), so `ENSEMBLE_THRESHOLD` and `WEIGHT_BASELINE` tuned against the old mapping need re-checking with `scripts/eval_baseline.py`. The offline bench shares the formula. No model retrain is needed.

### Added
- **Suppression rules can match the source port (`src_port`).** A rule limited by `dst_port` only covers the client→service direction; the replies of a service (e.g. the Synology Squid proxy `.89:3128` answering `.189`, or raspi-189 answering the blackbox-exporter probes) go to an ephemeral destination port and slipped through, so HTML in those replies kept firing critical `payload:xss` alerts (supervised engine: benign). `suppression_rules.src_port` (Alembic `b9c0d1e2f3a4`, nullable) lets a rule say `src_ip` + `src_port` → `dst_ip`; it counts as a port for the narrow-rule test, so it may last up to 365 days. API `POST /api/suppression-rules` accepts `src_port`; the detector writer and `/api/predict` both match it. **Deploy order:** recreate `api` (applies the migration) before the detector.
- **Recall per attack class from a PCAP replay.** `scripts/pcap_replay.py` scores flows by the packets' capture time as they time out, attributes payload hits to their own flow, matches ground truth per flow (`--labels`, either direction) or per attacker and time window (`--attacks`, new), and reports recall per class, the benign false-positive rate, the rules that fired and a threshold sweep (`--report report.md`). The old replay accumulated payload hits per source host, so every later flow of an attacker looked like the attack. New `scripts/make_labelled_pcap.py` builds a synthetic labelled suite (benign background plus port scan, SYN flood, SQL injection, XSS, SSH brute force, DNS burst); method, limits and the current result are in `doc/evaluation.md` (wiki: Evaluation).
- `FlowExtractor.process_packet`, `FlowExtractor.collect_expired` and `HostExtractor.process_packet` / `extract_features` accept an optional capture time (default: wall clock, so live capture is unchanged).

### Fixed
- **Ethernet frame padding was counted as application data, so `syn_scan` could never fire on a live capture.** The NIC pads frames shorter than 60 bytes (every bare SYN, ACK or RST) and Scapy shows the padding as a trailing `Padding` layer; `FlowRecord.add_packet` took `bytes(tcp.payload)` and counted the six zero bytes as a data packet. A 40-SYN flood therefore had `fwd_act_data_pkts = 40` instead of 0, the rule's `< 5` clause failed, and the live detector stayed silent although the same traffic in a pcap without padding (or in a unit test) was flagged. The padding is now stripped (`_l4_payload`), for TCP and UDP. Found by running the real capture path (sniff, packet queue, dispatcher, pipeline) on the Raspberry Pi while a raw-socket SYN flood was sent from another host: the flow reached `on_flow_complete` with 40 SYNs and no alert. **Side effect to expect:** every flow with bare ACK/SYN/RST packets changes in `fwd_act_data_pkts` and in the payload features (entropy, sizes) the supervised model sees, and the live baseline was trained on the old values, so its drift score and alert volume can move until it retrains (hourly at the default trigger).
- Docs showed `pcap_replay.py` flags that do not exist (`--pcap`, `--output-features`, `--model-path`, `--ground-truth`); corrected, and the output format in `doc/digital-twin-sandbox.md` matches the new script.

## [2.0.0-rc.1] - 2026-11-04

First pre-release since 1.2.1 (1.3.0 below was never tagged and is included here). **Contains breaking security changes**: see the Security section and "Upgrading to 2.0" in `doc/deployment.md`.

### Security
- **`/api/auth/users` was open in API-key-only mode.** The key middleware skipped every `/api/auth*` path and `require_role` does nothing without `JWT_SECRET`, so with only `API_KEY` set anyone could list, create (admin included) and delete users without a key. Only `/api/auth/token` is exempt now; `/api/auth/users*` is exempt only when JWT is on (the admin role check guards it) and needs `X-API-Key` otherwise. Deployments running with `API_KEY` alone were affected; no credentials leak (password hashes are not returned), but an attacker could create an admin user, so check `GET /api/auth/users` for unknown accounts.

### Added
- **`SECURITY.md` and `CODE_OF_CONDUCT.md`**: how to report a vulnerability privately (GitHub security advisories), the supported versions, and the trust boundaries that define scope (mandatory auth, trusted MLflow registry, raw-socket capture, Guardian whitelist, secrets).
- **`geoip2` is installed in the image** (`geoip2==5.3.0`, `maxminddb==3.2.0`, hashed locks regenerated with every other pin held). GeoIP enrichment stays off until `GEOIP_DB_PATH` points at a `.mmdb` City database (GeoLite2 or DB-IP Lite); before, setting it had no effect because the library was missing.
- **Baseline evaluation bench** (`scripts/eval_baseline.py`): fits with the detector's own `fit_models()` on a chronological split of benign host vectors and reports false positives on the newest benign rows, recall and AUC for six simulated attacks (built with the real `HostExtractor`), score saturation and features that drift over time. `BASELINE_DUMP_DIR` (off by default) makes the collector write each window to disk so the bench can run on real traffic. `src/engines/baseline_scoring.py` now holds the score formulas shared by `BaselineEngine` and the bench (no behaviour change).
- **Suppression rules can be limited to a destination port** (`dst_port`, Alembic `a8b9c0d1e2f3`). A narrow rule (`src_ip` or `dst_ip` plus `dst_port`) may last up to 365 days instead of 7, so recurring monitoring traffic (e.g. a blackbox exporter probing a service) can be silenced without silencing the whole host. The API applies the migration at startup: recreate `api` before the detector.
- **Baseline stability gate**: a retrained window is no longer promoted when its LSTM threshold is more than `BASELINE_THRESHOLD_MAX_RATIO` (3.0) times above/below the median of the last accepted windows; after `BASELINE_MAX_CONSECUTIVE_REJECTS` (3) rejections in a row the new level is accepted as a regime change. Seen on raspi-189 with 3000-vector windows: p99 thresholds of 0.32 and 8.93 for consecutive windows of the same network. Larger windows (`BASELINE_MIN_VECTORS`) also steady it.

### Changed
- **Detector `mem_limit` 1.5g → 2g** in `docker-compose.yml` (1.32 GiB used two days after deploy on a Pi 5).
- **Docs:** `doc/deployment.md` / wiki `Deployment` gain "Operating Notes" (`[ALERT]` vs `[SUPPRESSED]`, narrow suppression rules, baseline training, memory) and "Upgrading to 2.0"; `DRIFT_MIN_FLOWS` documented; `SECURITY.md` lists supported versions.
- **Honest defaults and status.** `.env.example` (which `docker-compose.yml` loads before `.env`) no longer gives 40 % of the ensemble to the synthetic demo Isolation Forest / LSTM: weights are now supervised 0.40, iforest 0.10, lstm 0.00, rules 0.20, baseline 0.30. The README has a "Project status" section (AGPL v3, no official release yet, what is solid, demo-only or experimental), its engine table lists the baseline engine and flags the demo models as synthetic, and `doc/product.md` no longer claims enterprise-grade detection or full parity with commercial NDR (competitor cells are marked as generalisations; baseline and feedback learning are marked experimental/partial). Deployments that set their own `WEIGHT_*` in `.env` are unaffected.
- **Host volume features are windowed instead of cumulative (host-feature schema 2).** `total_packets`, `total_bytes`, `session_duration`, `packets_per_sec` and `bytes_per_sec` were totals since a host was first seen, so on stationary traffic they grew x8.5 in about an hour and the baseline LSTM, trained on one hour, scored the next as unusual (16 % of benign rows above 0.65 on the first raspi-189 window, all from the LSTM). They are now computed over the host's last `HOST_WINDOW_SIZE` packets. Models carry `feature_schema.txt`; `BaselineEngine` ignores any model trained on another schema, so after deploying it stays off until one new window is trained (about an hour at the current thresholds). The legacy demo IsolationForest/LSTM read the same 18 features and see the new values too.
- **Dashboard Geography tab says why it is empty**: no alerts, only private/multicast sources (nothing to locate), or public sources without a location (GeoIP disabled or database missing, with the setting to fix it). It used to show one generic line.
- **Baseline LSTM trains on per-host sequences with a chronological split.** `WindowTrainer` used to shuffle all rows and slide a window over the mix of hosts, while the engine scores one `seq_len` buffer per source IP, so the LSTM never saw the structure it is scored on and a random split leaked neighbouring rows into validation. Sequences are now built inside each host (`_to_host_sequences`) and the oldest 80 % of the window trains, the newest 20 % validates (`_temporal_split`). Hosts with fewer than `seq_len` vectors in a split contribute no sequence. The IsolationForest is unchanged apart from the split.
- **Suppressed detector alerts are logged as `[SUPPRESSED]`** (`src=… | dst=… | dport=… | score=… | type=… | rule=#N`). The `[ALERT]` line is written at detection time, before suppression is evaluated, so it also covers alerts that are then suppressed; count `[SUPPRESSED]` to separate them.

### Security
- **BREAKING: the API refuses to start without authentication** — if neither `API_KEY` nor `JWT_SECRET` is set, importing `src.api.main` exits non-zero unless `AUTH_DISABLED=true` (only the literal `true`; logs a warning). The sandbox opts in explicitly; set `JWT_SECRET` or `API_KEY` in `.env` before redeploying (cnds#20).

- **Role checks on every alerts, incidents and predict route when JWT auth is enabled** (cnds#21, #1). Before, `GET /api/alerts`, `/alerts/trends`, `/alerts/{id}`, `/incidents`, `/stats`, `/suppression-rules`, `/adaptive-weights`, `/dns-log`, **`PATCH /api/alerts/{id}`** and **`POST /api/predict`** accepted any caller. Now reads need `viewer`, `analyst` or `admin`; `PATCH /alerts/{id}` and `POST /predict` need `analyst` or `admin`. **BREAKING for JWT deployments:** every client must send a token. The dashboard and `scripts/demo_seed.py` now authenticate (`CNDS_API_KEY`, or `CNDS_API_USER` + `CNDS_API_PASSWORD`; `API_KEY` / `CNDS_API_TOKEN` for the seed). Without `JWT_SECRET` nothing changes: API-key and `AUTH_DISABLED=true` deployments stay as before, and the API key still grants full access.

- **Model artifacts are verified before loading** (cnds#23). `joblib.load` on `models/*.joblib` / `*.pkl` now goes through `src/model_integrity.py`, which checks a SHA-256 manifest (`scripts/model_manifest.py write|check`). `MODEL_INTEGRITY_MODE=auto` (default) enforces when `models/MANIFEST.sha256` exists and warns when it does not; `enforce` and `off` are available. The FT-Transformer checkpoint is now loaded with `torch.load(weights_only=True)` (it holds only tensors and primitives). MLflow-downloaded artifacts are not covered.

- **The Guardian ignores alerts submitted through `POST /api/predict`** (cnds#22). New `alerts.source` column (`detector` | `api`, Alembic `d4e5f6a7b8c9`, existing rows backfilled as `detector`); `GUARDIAN_ALERT_SOURCES` (default `detector`) lists the sources it may act on. Before, any caller of `/api/predict` could make the Guardian DNS-block a LAN host by submitting a critical alert. Set `GUARDIAN_ALERT_SOURCES=detector,api` to restore the old behaviour (e.g. for the sandbox exerciser).

- **torch 2.6.0 and hash-pinned Docker dependencies** (cnds#24). The image now installs `torch==2.6.0` (fixes CVE-2025-32434; was 2.5.1) from `requirements-lock-amd64.txt` / `requirements-lock-arm64.txt` with `pip --require-hashes` (since #69 installed as the derived parts `requirements-lock-{torch,sci,rest}-<arch>.txt`). Regenerate the lock files with `scripts/lock_requirements.sh` (needs `uv`; it also runs `scripts/split_lock.py`). Transitive dependencies are now frozen at lock time instead of floating on every build; the arm/v7 fallback still installs `requirements.txt` unlocked.

- **Telegram Confirm/Undo buttons check who pressed them** (cnds#27). A callback is honoured only when it comes from `TELEGRAM_CHAT_ID` and the sender is in `TELEGRAM_ALLOWED_USER_IDS` (default: the private chat's own user; a group chat needs the list set explicitly). Before, any member of the chat could confirm or undo a block.

- **Detector containers run with minimum capabilities** (cnds#26). In `docker-compose.yml` and `docker-compose.sandbox.yml` the detector still runs as root (raw capture needs it; with uid 1000, `cap_add` leaves the capabilities ineffective), but now with `cap_drop: ALL`, only `NET_RAW` and `NET_ADMIN` added back, and `no-new-privileges`. The sandbox AdGuard image is pinned by digest instead of `:latest`. `read_only` is not set: the detector's write paths (MLflow, data dir) have not been audited.

- **Optional `METRICS_TOKEN` for `/metrics`** (cnds#25). When set, `GET /metrics` returns 401 without `Authorization: Bearer <token>`; Prometheus scrapes it with `authorization.credentials`. Unset keeps the endpoint public as before. The `/ws/alerts` half of the issue was fixed in #31/#33.

### Added
- **Baseline training trigger thresholds are configurable** (#65) — `BASELINE_MIN_VECTORS` (50000), `BASELINE_MIN_SRC_IPS` (20), `BASELINE_MIN_ELAPSED_SECS` (1800) and `BASELINE_MIN_PORT_ENTROPY` (2.5) replace the values hard-coded in `CompositeTrigger`. The defaults suit a large network; a home LAN needs lower ones (see `.env.example`) or the trigger never fires.
- **logwatch — log-based detection** (#53, #55, #60, #61) — `src/logwatch/`: Gitea access-log parser, declarative sliding-window rules (`rules/gitea.yaml`) evaluated by `LogRuleEngine`, `persist_alert()` storing hits as alerts with `source="logwatch"`, and `python -m src.logwatch.replay` to tune thresholds against old logs. The Guardian ignores these alerts by default. No live log tailer is wired in yet.
- **ntfy notification channel** (#62) — `NTFY_URL`, `NTFY_TOPIC`, `NTFY_USER`, `NTFY_PASSWORD`, `NTFY_TOKEN`; priority follows severity, empty `NTFY_URL` disables it.
- **`baseline_progress` log lines and baseline metrics without `--api`** (#67) — `main.py` starts the scrape thread when the detector runs without `--api`, so trigger progress is visible in `docker logs`.
- **`POST /api/predict` reports why an alert was suppressed** (cnds#3) — `suppressed` and `suppression_reason` (`rule #<id>: <reason>`) in the response. Suppressed alerts are still not persisted, so there is no `alerts.suppression_reason` column or `AlertOut` field; new `find_suppressing_rule()` returns the matching rule (`is_suppressed()` is unchanged).

- **`GET /api/engines`** (cnds#9) — registered engines with `enabled`, configured `weight` and `adaptive_weight`, built from a new `ENGINES` map and `describe_engines()` in `src/engines/registry.py`; `doc/engines.md` gains an "Adding an Engine" guide. The scorer still has one named field per engine (no automatic discovery), which the guide states.

- **Input-feature drift detection and `GET /api/drift-status`** (cnds#6) — `src/monitoring/feature_drift.py` compares the live 76 flow features, accumulated in tumbling windows on the capture path (O(76) per flow), with the training mean/std held by the FT-Transformer scaler; per-feature shift in training std, verdict from the share of drifted features, and a webhook/Telegram notice when a window gets worse. Settings: `DRIFT_ENABLED`, `DRIFT_WINDOW_FLOWS`, `DRIFT_MIN_FLOWS`, `DRIFT_FEATURE_Z`, `DRIFT_WARN_FRACTION`, `DRIFT_CRIT_FRACTION`. MLflow metric logging of drift events is not included.


- **Network asset inventory and `GET /api/assets`** (cnds#13) — the capture path counts per-IP traffic for LAN hosts (`src/inventory/assets.py`) and merges it into the new `host_profiles` table (Alembic `f6a7b8c9d0e1`) every `ASSET_FLUSH_SECS`; heuristic `server`/`workstation`/`iot`/`unknown` classification, `is_new` for hosts first seen in the last 24 h, alert count and a 0–100 risk score. `AlertOut` gains `src_asset_type`. Settings: `ASSET_INVENTORY_ENABLED`, `ASSET_FLUSH_SECS`.
- **Analyst feedback labels** (cnds#7) — `alerts.label` (`tp` | `fp` | `unknown`, Alembic `e5f6a7b8c9d0`) settable through `PATCH /api/alerts/{id}`; `GET /api/feedback-stats`; `GET /api/feedback-export` (training CSV in the 76-feature schema). Detector alerts now store their `flow_features` too (before, only `/api/predict` alerts did), so labels on them are usable as training rows. An `fp` label counts in adaptive weights like a "false positive" note. Automatic retraining and MLflow registration of candidate models are not included. Setting: `FEEDBACK_RETRAIN_THRESHOLD`.
- **`PATCH /api/incidents/{id}`** (cnds#4) — update an incident's `status`, `notes` and `assigned_to`; admin or analyst when JWT is on. The status only moves forward (`open` → `investigating` → `resolved` → `closed`), a backward move is a 409, and `resolved_at` is set automatically on `resolved`/`closed`.
- **Triage agent — MCP roadmap phase 2 (`src/triage/`, `python -m src.triage`)** — an out-of-process consumer that annotates unacknowledged alerts at or above `TRIAGE_MIN_SEVERITY` with an advisory verdict (`likely_malicious`/`likely_benign`/`needs_human`), confidence, evidence tagged by source, an analyst recommendation and optional ATT&CK ids. Two modes: `workflow` (CNDS assembles context through the sanitising MCP query layer; the model makes one call with no tools — the default) and `agent` (the model gets only the read-only `cnds` MCP tools). Backend is `claude -p` with `--json-schema`, `--tools ""`, `--permission-mode dontAsk`, `--max-turns`, `--max-budget-usd`, `--no-session-persistence`, and `--strict-mcp-config --allowedTools mcp__cnds` in agent mode; it runs in an empty temp directory.
- **`triage_annotations` table** (Alembic `c3d8e1f4a7b2`) — append-only; the runner writes nothing else. Failed or schema-invalid answers are stored as `backend_error`/`invalid_output` with verdict `needs_human`, so failures are visible and not retried in a loop.
- **Deterministic guards over the model** (`src/triage/policy.py`) — confidence floor → `needs_human`; no `confirm_block`/`undo_block` without a Guardian action on the alert; no `confirm_block` on a Guardian-whitelisted source; benign+block contradiction → escalate. `model_verdict` and `policy_notes` keep the raw opinion and what changed. Model text is scrubbed like attacker-influenced fields before it is stored.
- **Spend control** — per-call `TRIAGE_MAX_USD_PER_ALERT`, rolling 24 h `TRIAGE_DAILY_BUDGET_USD`, `TRIAGE_BATCH_SIZE` per run.
- **`get_alert` returns `agent_triage`** — the latest annotation, labelled advisory. The runner reads alerts with `include_triage=False` so a re-triage is not anchored on the previous model opinion.
- **`scripts/eval_triage.py`** — agreement with analyst labels (`[tp]`/`[fp]` at the start of acknowledgement notes): coverage, deferral rate, precision/recall of `likely_malicious`, guard hit rate, mean cost and latency.
- **`tests/test_triage.py`** — schema, guards, prompt wrapping, least-privilege CLI argv, CLI output parsing, runner selection/idempotence, failure recording, daily budget, MCP exposure, and an AST check that no triage module imports the Guardian, creates mitigation rows or assigns alert workflow fields.
- **Date-range filters on `GET /api/alerts`** (#5, [ADR 0001](docs/adr/0001-date-range-filter-get-api-alerts.md)) — optional `start` / `end` (inclusive ISO 8601; naive values are read as UTC; `start` after `end` returns 422) and `hours` (last N hours). All filters combine with `severity`, `acknowledged`, `src_ip` and with each other (AND). Backward compatible.

### Changed
- **`syn_scan` added to the default `CRITICAL_RULES`** (#50) and **the rule's condition fixed** (#49): it was mathematically unreachable, and once it fired it still never surfaced an alert.
- **Suppression rules now apply to alerts written by the capture pipeline** (#66) — before, they only affected `POST /api/predict`.
- **Payload regex rules are skipped on encrypted or high-entropy payloads** (#68) — a TLS record header, or at least 256 bytes with entropy of 7.0 bits/byte or more; chance matches in bulk TLS/backup traffic no longer raise `CRITICAL_RULES` alerts.
- **The Docker image installs dependencies in three layers** (#69) — `requirements-lock-{torch,sci,rest}-<arch>.txt`, split from `requirements-lock-<arch>.txt` by `scripts/split_lock.py` (run by `scripts/lock_requirements.sh`; `tests/test_lock_split.py` keeps them in sync), so no layer is large enough to hit the registry's commit timeout. The Jenkinsfile registry push is wrapped in `retry(4)` with `sleep 90` between attempts.
- **The unsupervised baseline is registered with `MlflowClient.create_model_version`** (#70), which works with a 3.x client against a 2.x MLflow server.
- **`hours` is bounded on `GET /api/alerts` and `GET /api/alerts/export`** (#16, [ADR 0002](docs/adr/0002-bound-hours-get-api-alerts-api-alerts.md)) — `1 <= hours <= 87600` (10 years, `MAX_HOURS` in `src/api/routers/alerts.py`). Larger values now return 422 instead of an `OverflowError` 500.
- **Jenkinsfile** — images are pushed to the registry only from `master` (or the legacy single-branch job); other branches build and test only. A new advisory "Claude PR review" stage posts a review on the Gitea PR and never fails the build.

### Fixed
- **Threat-intel feeds no longer fail every hour** — the default JA3 feed is now the abuse.ch SSLBL CSV (the previous URL returned 404), CSV feeds (hash in the first column) are accepted, and the AbuseIPDB fetch is skipped with one warning when `ABUSEIPDB_API_KEY` is empty (the API answers 401 without a key).
- **Payload and JA3 attribution** — payload pattern hits and the TLS ClientHello JA3 fingerprint are now attached to their own flow instead of whichever flow from the same host expired next; `payload_matches`, ports and protocol are persisted on alerts written by the capture pipeline.
- **`sql_injection` and `command_injection` payload regexes** no longer match binary noise.

## [1.3.0] - 2026-09-14 (never tagged; shipped in 2.0.0-rc.1)

### Added
- **Read-only MCP server (`src/mcp_server/`)** — exposes the alert store to [Model Context Protocol](https://modelcontextprotocol.io) clients (Claude Code, Claude Desktop, any MCP-compatible agent) over stdio, so an analyst can triage conversationally instead of paging through alert JSON. Opt-in and out of process: the protocol SDK lives in a separate `requirements-mcp.txt` and nothing in the detector, API or dashboard imports it. Nine tools: `list_alerts`, `get_alert`, `get_ip_profile`, `alert_trends`, `get_stats`, `list_incidents`, `list_mitigation_actions`, `list_suppression_rules`, `get_detection_config`.
- **Read-only enforced at the database engine, not by convention** (`src/mcp_server/db.py`) — a dedicated engine applies `PRAGMA query_only=ON` per connection on SQLite and the `postgresql_readonly` execution option (→ `SET TRANSACTION READ ONLY`) on PostgreSQL. A future editing mistake in a query function cannot corrupt the alert store; a test asserts a raw `INSERT` raises, and a second greps `queries.py` for write calls.
- **No enforcement tools, deliberately** — there is no `block_ip`/`unblock_ip`/`acknowledge_alert`. The Guardian stays the sole actuator for mitigation because it is deterministic, circuit-broken and auditable; substituting a non-deterministic LLM would be a security regression. `test_catalogue_exposes_only_read_verbs` fails the build if a mutating tool is ever added.
- **Attacker-influenced field sanitisation** (`src/mcp_server/sanitize.py`) — once alert data reaches an LLM the network becomes an input channel to the agent, so `src_ip`/`dst_ip` are parsed with `ipaddress`, `ja3_string`/`ja3_hash` are checked against canonical syntax, and free text is length-bounded, stripped of control characters and de-delimited (code fences, angle brackets). Payloads carry `_untrusted_fields` plus an advisory. It intentionally does **not** pattern-match for malicious intent — that is trivially bypassed and manufactures false confidence; the real control is that no tool can actuate anything. Audit of the schema confirmed the surface is narrow by construction: `triggered_rules`/`payload_matches` hold closed pattern names from `features/payload_analyzer.py`, and raw payload bytes are never persisted.
- **`get_ip_profile` tool** — the triage primitive the REST API lacked: aggregates one source IP's alert totals, first/last seen, severity and attack-type breakdown, most frequent triggered rules, targeted ports, distinct JA3 fingerprints, score max/mean, how many of its past alerts were acknowledged (the best available proxy for prior human verdicts), its Guardian mitigation history, and the policy in force for it (Guardian whitelist, detection allowlist/blocklist) — the last of which explains why a critical alert produced no block without the analyst reading `.env`.
- **`get_detection_config` tool** — thresholds, engine weights, `CRITICAL_RULES`, rule thresholds, dedup/cooldown windows, correlation settings, Guardian policy and IP lists. An `ensemble_score` is uninterpretable without its threshold, and a `payload:sql_injection` hit fires an alert through `CRITICAL_RULES` regardless of the weighted blend; without this an agent mis-ranks alerts confidently. A test asserts no `password`/`token`/`secret`/`api_key` substring can appear in its output.
- **`tests/test_mcp_server.py`** — 102 tests covering every query function, sanitisation, the tool catalogue/dispatch contract (including that schema properties match handler signatures, which would otherwise only surface as a runtime `TypeError`), the read-only guarantees, and protocol error semantics through a real in-process client/server pair. Coverage: `sanitize.py` 100%, `queries.py` 99%, `tools.py` 97%.

### Fixed
- **Stale ensemble weights in `README.md` and `doc/index.md`** — both documented weights that no longer matched `src/config.py`. The README claimed Supervised 35% / IF 25% / LSTM 15% / Rules 5% / Baseline 20%, and `doc/index.md`'s diagram claimed 40/30/20/10 while omitting the Baseline engine entirely. Actual defaults are 30/20/10/25/15; `WEIGHT_RULES` was deliberately raised from 0.05 to 0.25 (a certain signature match previously could not clear `ENSEMBLE_THRESHOLD` on its own) and the documentation was never updated to match.
- **Missing 1.2.1 row in `doc/index.md`'s version history** — the table stopped at 1.2.0 although CHANGELOG had a 1.2.1 entry.

### Notes
- **Known limitations, all consequences of running out of process** — the DNS query log (`enrichment/dns_logger.py`) and the threat-intel indicator sets live in in-memory structures inside the detector process, so no MCP tool can reach them; likewise `/health` engine availability and live capture stats. None requires a schema change to lift, but each would need either persistence or an HTTP call into the running API.
- **No authentication, by design** — the MCP client spawns the server as a subprocess over stdio and it inherits the OS user's privileges. It is an operator-local tool; the DB file's permissions are the access-control boundary. Do not expose it over a network transport. For PostgreSQL, give it a role with only `CONNECT` and `SELECT`.
- Phases 2 (an async triage agent that annotates alerts with a suggested verdict, finally feeding `adaptive_weights` the acknowledged samples it waits for) and 3 (agent-proposed mitigations routed through the existing Telegram Confirm/Undo handshake) are documented in `doc/mcp-server.md` but **not implemented**.

## [1.2.1] - 2026-07-05

### Security
- **Removed insecure default `POSTGRES_PASSWORD` fallback** — `docker-compose.yml` fell back to the guessable literal `cnds` whenever `POSTGRES_PASSWORD` was unset. Compose now refuses to start (`${POSTGRES_PASSWORD:?...}`) instead of silently using a weak password. Documented the now-mandatory var in `.env.example` and `doc/deployment.md`.

### Fixed
- **`/api/predict` alert persistence broken against Postgres** — same root cause as the guardian timezone bug below: `Alert(timestamp=datetime.now(timezone.utc), ...)` bound a tz-aware datetime into a naive `DateTime` column via the async session, so asyncpg silently rejected every insert (`alert_id` came back `None`, no visible error in `docker logs`). Confirmed live against raspi-62 while testing the guardian with a simulated attack through this exact endpoint.
- **Timezone bug was systemic, not guardian-only** — every async code path that touches a `DateTime` column (`src/api/routers/alerts.py`, `src/api/routers/predict.py`, `src/enrichment/correlation.py`, `src/enrichment/suppression.py`, in addition to the guardian) used `datetime.now(timezone.utc)` (aware) against naive columns. This broke `is_suppressed()`/`cleanup_expired()`, `correlate_alert()`, and the periodic cleanup task, in addition to `/api/predict` and the guardian actions above. Fixed by introducing `src/timeutils.utcnow()` as the single naive-UTC helper used everywhere, replacing the guardian module's duplicate `_utcnow()` helpers. Added `tests/test_timeutils.py` as a regression guard that introspects every model's `DateTime` column defaults and asserts they're naive.

## [1.2.0] - 2026-07-04

### Added
- **Guardian auto-response module (`src/guardian/`)** — opt-in (`GUARDIAN_ENABLED=false` by default) background asyncio consumer of the alerts table that automatically mitigates `GUARDIAN_MIN_SEVERITY`-and-above alerts. Ships with an `AdGuardBackend` (DNS-level blocking via AdGuard Home's `/control/access/list` + `/control/access/set`) behind a small `MitigationBackend` protocol so other enforcement points can be added later. Includes a device whitelist (`GUARDIAN_WHITELIST`), a circuit breaker against alert storms (`GUARDIAN_CIRCUIT_MAX_ACTIONS`/`_WINDOW_SECS`), and automatic timer-based rollback (`GUARDIAN_BLOCK_MINUTES`). Deliberately reads from the alerts table rather than hooking into `src/pipeline.py`'s capture path.
- **`mitigation_actions` table** (`src/api/models.py` `MitigationAction`/`MitigationStatus`, migration `f7c9a2b4e1d3`) — audit trail of every guardian action: `src_ip`, `status` (`pending`/`confirmed`/`undone`/`expired`), `reason`, `alert_id`, `expires_at`.
- **Telegram inline Confirm/Undo buttons** (`src/guardian/telegram_listener.py`) — long-polls `getUpdates` (no webhook required) to let an operator confirm a block as permanent or undo it early. Inactive until `TELEGRAM_BOT_TOKEN`/`TELEGRAM_CHAT_ID` are set; the guardian still blocks and auto-rolls-back on schedule without it.
- **PostgreSQL service in `docker-compose.yml`** — `api` and `detector` run as separate containers, and SQLite has no concurrent-writer support, so a `postgres` service is now part of the default compose stack instead of a documented-but-manual option.
- **Per-service resource limits in `docker-compose.yml`** (`mem_limit`/`cpus` on `api`, `detector`, `postgres`, `dashboard`) so a single-board/homelab host isn't starved by other services on the same box.

### Changed
- **`docker-compose.yml` `env_file` order** — `.env.example` now loads before `.env` in every service. Compose applies the *last* listed file as the override; with the previous order, `.env.example`'s blank defaults were silently clobbering real values set in `.env` (`JWT_SECRET`, `CAPTURE_INTERFACE`, `LOG_FORMAT`, etc.).
- **`dashboard/app.py`** — the Streamlit dashboard is now gated behind the `dashboard` compose profile rather than started unconditionally, since Grafana or the guardian's own notifications may already cover monitoring in some deployments.

### Fixed
- **Missing `requests` dependency** — `src/enrichment/threat_intel.py` imports `requests` unconditionally, but it was never declared in `requirements.txt`. Unit tests never caught it because they don't exercise the full FastAPI lifespan (the import is lazy, inside `lifespan()`); first real boot against a production database failed with `ModuleNotFoundError` and Uvicorn exit code 3.
- **Missing `psycopg2-binary` dependency** — `alembic/env.py` converts the async `DATABASE_URL` (`+asyncpg`) to `+psycopg2` for Alembic's synchronous migration engine, but nothing installed that driver. The resulting exception was silently swallowed by `database.py`'s broad `except Exception: fall back to create_all()`, masking the real failure and leaving Alembic's own `alembic_version` tracking table unpopulated even though the schema was created.
- **Timezone-aware datetimes bound against naive `DateTime` columns** — the new guardian code and `MitigationAction.created_at`'s default both used `datetime.now(timezone.utc)` (aware) against plain `DateTime` (naive, matching `Alert`/`Incident`/`SuppressionRule` elsewhere in `models.py`). asyncpg rejects this (`can't subtract offset-naive and offset-aware datetimes`) even though SQLite (used in the test suite) does not — the bug only surfaced against a real PostgreSQL deployment. Fixed with a `_utcnow()` helper returning naive UTC, used throughout `src/guardian/`.
- **Dashboard `ZeroDivisionError`** (`dashboard/app.py`) — the Acknowledge Rate metric used `stats.get('total_alerts', 1)` to guard a division, but `dict.get(key, default)` only falls back to `default` when the key is *absent*, not when it's present and falsy. With zero alerts, `total_alerts` is `0` (present), so the guard never applied.

## [1.1.1] - 2026-05-05

### Added
- **`FT_TEMPERATURE` env var** — temperature scaling factor applied to FT-Transformer logits before softmax (default `2.0`). Reduces systematic over-confidence in Transformer classifiers (observed max probability drops from ~0.97 to ~0.85 on typical attack flows). Set to `1.0` to disable. Documented in `.env.example`, `src/config.py`, and `doc/ml-models.md`.
- **ARM64 Docker support** — `ARG TARGETARCH=amd64` added to `Dockerfile`. `amd64` builds pull the explicit `+cpu` PyTorch wheel from the PyTorch index; `arm64` (e.g. Raspberry Pi 5) pulls the standard PyPI `manylinux2014_aarch64` wheel; `arm/v7` has no official PyTorch wheel and degrades gracefully to the RF fallback.

### Changed
- **`scikit-learn>=1.6.1,<2.0` pin in `requirements.txt`** — upper bound added to prevent a scikit-learn 2.0 ABI break from silently invalidating the serialized `StandardScaler` in `unified_scaler.pkl`.

---

## [1.1.0] - 2026-05-04

### Added
- **Unified FT-Transformer supervised engine** — `FTTransformerEngine` (`src/engines/ft_transformer_engine.py`) wraps the Optuna-tuned FT-Transformer trained jointly for ML-IDS and cnds. Test F1 macro 0.6197 on UNSW-NB15 (vs 0.6095 XGBoost baseline). Smoke-test reproduces 0.6194 through the cnds engine path.
- **Importable model class** — `src/models/ft_transformer.py` exposes the `FTTransformer` `nn.Module`, `load_checkpoint`/`build_from_checkpoint` helpers, and the `UNIFIED_CLASS_LABELS` tuple for consumers that need to decode class ids.
- **MLflow registry loading** — engine pulls `models:/ml-ids-unified-ft-transformer/<latest>` from the homelab MLflow server, with automatic local-checkpoint fallback (`models/unified/unified_ft_transformer.pt` + `unified_scaler.pkl`).
- **Config knobs** — `FT_MODEL_FILE`, `FT_SCALER_FILE`, `FT_USE_GPU`, `FT_SCORE_THRESHOLD`, `MLFLOW_FT_REGISTRY_NAME`, `MLFLOW_FT_STAGE`.
- **Smoke test script** — `scripts/smoke_test_ft_unified.py` reproduces the published test F1 macro on the held-out 15 % split.
- **Integration tests** — `tests/test_ft_transformer_engine.py` (7 tests) exercises the load → scale → forward → softmax path on real attack/benign rows from the dataset.
- **Live capture runbook** — `doc/UNIFIED_FT_LIVE_RUNBOOK.md` documents the manual hping3 + nmap end-to-end test against real traffic.

### Changed
- **Engine registry** — `src/engines/registry.py` now picks `FTTransformerEngine` when its checkpoint is available, otherwise falls back to the legacy `SupervisedEngine` (Random Forest). Both implement the same `predict` / `anomaly_score` interface, so `pipeline.py`, the ensemble, and the API are unchanged.
- **Test isolation** — `tests/conftest.py` sets `FT_MODEL_FILE=__disabled_in_tests__` so the registry singleton does not pull torch into `sys.modules` during pytest collection (which would break `test_baseline_engine`'s fake-torch fixture).
- **Model construction** — `FTTransformer.__init__` now wraps tokenizer + encoder construction in `torch.no_grad()` and uses two-step `nn.Parameter` init to survive autograd state contamination from the same fake-torch fixture.
- **`.dockerignore`** — switched to `models/**/*.{joblib,pkl,pt}` plus explicit allow-list for the bundled RF lite, the FT-Transformer checkpoint, the FT scaler, and the FT metadata. The previous patterns (`models/*.joblib` etc.) silently excluded `models/rf_lite_model.joblib` — committed for out-of-the-box detection — from every Docker image, leaving the supervised slot disabled when MLflow was unreachable.

### Fixed
- **Logging under pytest** — `setup_logging()` is now a no-op when `pytest` is in `sys.modules`. Before, `src/api/main.py` calling it at module load wiped pytest's `caplog` handlers, which silently broke `caplog.text` assertions for every test that imported the API (the `test_full_cycle_drop_then_fire_then_log` regression).
- **`stub_torch` fixture in `tests/engines/test_baseline_engine.py`** — reworked from `scope="session"` (with a guard that silently no-op'd whenever torch was already in `sys.modules`) to `scope="function"` with a snapshot/restore of every `torch.*` key, so the fake mock is always installed during these tests and the real module is fully restored afterwards. Previously, sibling files (`test_window_stability.py`, `test_ft_transformer_engine.py`) saw a half-mocked torch and failed with `AttributeError: 'builtin_function_or_method' object has no attribute 'side_effect'` and `ModuleNotFoundError: torch._C is not a package`.

## [1.0.9] - 2026-04-06

### Added
- **Bundled lite supervised model** — `models/rf_lite_model.joblib` (1.6MB) committed to the repo; trained on 50k stratified sample of CIC-UNSW-NB15 (91% accuracy, 2.4% FP rate at threshold 0.90). Users get functional intrusion detection on `git clone` with no setup required.
- **3-tier model load chain** — `SupervisedEngine` now tries: (1) MLflow registry, (2) full local `rf_model.joblib`, (3) bundled `rf_lite_model.joblib`.
- **`--lite` flag in `train_rf.py`** — generates the bundled lite model in ~0.3s (50k sample, 25 estimators, max_depth=10, no SMOTE).
- **`RF_LITE_MODEL_PATH` config** — env var `RF_LITE_MODEL_FILE` overrides the lite model path.

## [1.0.8] - 2026-04-06

### Added
- **MLflow artifact store** — model artifacts registered to S3-compatible storage on `your-minio-host:9000`; model `cnds-supervised` available in registry at `your-mlflow-host:5050`.
- **Proxy bypass in MLflow init** — `mlflow_registry.init()` and `train_rf.py` unset `HTTP_PROXY`/`HTTPS_PROXY` so boto3 reaches the S3-compatible storage LAN endpoint directly.
- **`.env.example`** — documents `MLFLOW_TRACKING_URI`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `MLFLOW_S3_ENDPOINT_URL` for homelab setup.

## [1.0.7] - 2026-04-06

### Changed
- **Full Pipeline in `train_rf.py`** — training now wraps preprocessing (clip → log1p on 48 skewed features → StandardScaler) + RF into a single sklearn `Pipeline`; no separate scaler needed at inference time.
- **Pipeline-aware `SupervisedEngine`** — `_get_classifier()`, `_get_n_features()`, `_get_classes()` helpers unwrap `Pipeline` objects; supports both Pipeline and plain estimator formats transparently.
- **`MLFLOW_TRACKING_URI` default** — points to homelab server (`your-mlflow-host:5050`); set to empty to disable.

## [1.0.6] - 2026-04-06

### Added
- **`RF_SCORE_THRESHOLD`** (default `0.90`) — RF anomaly scores below this are zeroed to suppress low-confidence false positives. Env var: `RF_SCORE_THRESHOLD`.
- **`eval_engines.py`** — diagnostic script evaluating RF and IF engines with synthetic CIC-UNSW-NB15-like traffic; outputs classification report, binary precision/recall sweep, and score distributions.

### Changed
- **Real RF model** — replaced random demo model with one trained on full CIC-UNSW-NB15 (447k flows, 100 estimators, class_weight=balanced); accuracy 93%, FP rate 1.9% at threshold 0.90.
- **`BENIGN_LABEL`** updated to `"Benign"` to match CIC-UNSW-NB15 taxonomy (was `"BENIGN"` for the demo model).
- **`anomaly_score()`** now uses `1 - P(Benign)` instead of confidence of the predicted class for better calibration.

## [1.0.5] - 2026-04-06

### Added
- **Extended Prometheus metrics** — `cnds_alerts_suppressed_total` counter (labels: `reason=dedup|suppression_rule`) and `cnds_ensemble_score` histogram (fine-grained buckets, label: `is_anomaly`).
- **Engine label on alert counter** — `cnds_alerts_total` now includes `engine` label (primary engine by score contribution).
- **`observe_ensemble_score()`** — called on every `/api/predict` request regardless of whether an alert fires.
- **`inc_suppressed()`** — incremented on both dedup hits and suppression rule matches.
- **Test suites** — `test_predict.py`, `test_pipeline.py`, `test_suppression.py`, `test_correlation.py` (67 tests).

## [1.0.4] - 2026-03-31

### Changed

- **Pipeline extraction** — detection pipeline callback (`on_flow_complete`, alert persistence, dedup, trusted-outbound filtering) extracted from `main.py` into `src/pipeline.py` for cleaner separation of concerns
- **CIDR support for IP lists** — `IP_ALLOWLIST` and `IP_BLOCKLIST` now accept CIDR ranges (e.g. `10.0.0.0/8,192.168.1.50`) in addition to individual IPs
- **Suppression rule caching** — suppression rules are now cached in memory with a 10-second TTL, avoiding a DB query per alert; cache is invalidated on rule create/delete
- **Payload analyzer simplification** — removed thread-per-regex pattern matching; uses direct `re.search()` on bounded 4KB input instead (pre-screen regex still filters benign payloads)
- **WebSocket connection limit** — `/ws/alerts` now rejects connections beyond 100 concurrent clients (close code 4029)
- **Alembic in thread executor** — `init_db()` runs Alembic migrations via `run_in_executor` to avoid blocking the async event loop
- **Lazy asyncio.Lock** — predict router's dedup lock is now lazily initialized to avoid creating it outside an event loop
- **Flow heap compaction** — `FlowExtractor._evict_oldest()` now compacts the expiry heap to prevent unbounded growth from stale references
- **SQLite concurrent-writer warning** — `main.py --api` now logs a warning when using SQLite, recommending PostgreSQL for production
- **Pydantic v2 migration** — replaced deprecated `class Config` with `model_config = ConfigDict(from_attributes=True)` in all Pydantic schemas (eliminates 4 deprecation warnings)
- **JWT test secrets** — test suite uses 32+ byte HMAC secrets (eliminates `InsecureKeyLengthWarning`)

### Fixed

- **docker-compose detector** — removed misleading `CNDS_API_URL` env var from detector service (uses `network_mode: host`, cannot resolve service names)

## [1.0.3] - 2026-03-10

### Added

- **Periodic cleanup task** — background asyncio task runs every 5 minutes to purge expired suppression rules from the DB and prune inactive IPs from the rate limiter
- **GeoIP in capture pipeline** — alerts persisted from `main.py` now include `src_geo` enrichment (previously only the API predict endpoint did this)
- **Structured JSON logging** — set `LOG_FORMAT=json` for machine-parseable logs compatible with ELK/Loki/CloudWatch; alert logs include structured `extra` fields (`src_ip`, `ensemble_score`, `attack_type`, etc.)
- **API predict deduplication** — `/api/predict` now suppresses duplicate alerts from the same `(src_ip, attack_type)` within `DEDUP_WINDOW_SECS`, matching the capture pipeline behaviour
- **Engine interface protocol** — `src/engines/protocol.py` defines a `DetectionEngine` Protocol; ML engines are verified at import time via `isinstance` checks in the registry

## [1.0.2] - 2026-03-10

### Added

- **Alembic DB migrations** — schema versioning with auto-migration on API startup; falls back to `create_all` for in-memory test databases. Initial migration captures all existing tables (alerts, incidents, suppression_rules, users)
- **Alert deduplication in capture pipeline** — duplicate alerts from the same `(src_ip, attack_type)` pair are suppressed within the `DEDUP_WINDOW_SECS` window (default 300s), reducing alert fatigue from persistent scanners
- **WebSocket authentication** — `/ws/alerts` now requires a `?token=<JWT>` query parameter when `JWT_SECRET` is configured; unauthenticated connections are rejected with close code 4001/4003

### Changed

- `alembic` added to `requirements.txt`
- `src/api/database.py` — `init_db()` runs Alembic `upgrade head` instead of `create_all`

## [1.0.1] - 2026-03-10

### Fixed

- **Suppression logic inverted** — `min_severity` filter now correctly suppresses alerts at or below the specified severity level, not above it
- **Unbounded memory growth** — `confidence_decay` and `dns_logger` in-memory dicts are now bounded with LRU eviction (capped at `MAX_TRACKED_IPS`)
- **Race condition in rate limiter** — `RateLimitMiddleware` now uses `asyncio.Lock` to protect the shared hits dict
- **Hardcoded ensemble threshold** — the predict endpoint now uses `ENSEMBLE_THRESHOLD` from config instead of a hardcoded `0.55` after confidence decay
- **Severity logic divergence** — unified severity classification into a single `severity_from_score()` function in `ensemble/scorer.py`, used by both the capture pipeline and the API
- **Incorrect bulk transfer features** — the 6 CICFlowMeter bulk features now track actual consecutive-packet transfer segments instead of duplicating total byte/packet counts
- **UDP payloads not captured** — `FlowRecord.add_packet` now stores UDP payload samples alongside TCP, enabling payload feature extraction for DNS tunneling and UDP-based attacks
- **Sync DB writes blocking packet workers** — alert persistence in the capture pipeline now uses a dedicated writer thread with a bounded queue instead of blocking worker threads
- **FIFO eviction in dispatcher** — `Dispatcher._payload_hits` now uses `OrderedDict` with LRU eviction instead of FIFO
- **Host extractor evicts low-volume IPs** — eviction now targets the IP with the oldest last-seen timestamp, preserving low-and-slow attack patterns like C2 beacons
- **O(n) flow expiry scan** — `FlowExtractor.collect_expired` now uses a min-heap for O(k) expiry (k = expired flows) instead of scanning all active flows

### Security

- **IP address validation** — `PredictRequest` now validates `src_ip` and `dst_ip` fields using `ipaddress.ip_address()`, preventing injection via malformed IPs in logs, DB, and webhook payloads
- **Webhook payload data leak** — webhook notifications now send only safe summary fields (IP, severity, score, attack type, timestamp) instead of the full internal alert dict
- **Pinned torch version** — Dockerfile now pins `torch==2.5.1+cpu` instead of using an unpinned `>=2.0.0`

### Improved

- **Payload pre-screening** — `analyze_payload` now runs a cheap regex pre-screen before spawning per-pattern timeout threads, reducing thread churn on benign traffic
- **Shared utility module** — extracted duplicate `_entropy` implementations from `host_extractor.py` and `payload_analyzer.py` into `src/features/utils.py`
- **Docker Compose safety** — detector service no longer shares the SQLite DB volume with the API service, preventing concurrent-writer corruption; comments guide users toward PostgreSQL for production

### Changed

- **Dockerfile** — added default `CMD` so `docker run` without arguments starts the API server
- **requirements.txt** — added explanatory comment for the `anyio<4.0.0` pin
