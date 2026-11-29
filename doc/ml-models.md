# CNDS — ML/AI Models: Training and Retraining

This document covers the system's machine-learning models in detail — the unified FT-Transformer supervised engine (with a Random Forest fallback), the Isolation Forest and the LSTM Autoencoder — their feature engineering, the exact configuration parameters, the initial training and retraining procedures, ensemble calibration, the adaptive-weights system and the MLflow integration.

---

## Contents

1. [ML pipeline overview](#1-ml-pipeline-overview)
2. [Feature engineering](#2-feature-engineering)
   - 2.1 [76 Flow Features (CICFlowMeter)](#21-76-flow-features-cicflowmeter)
   - 2.2 [18 Host Features](#22-18-host-features)
   - 2.3 [10 Payload Features](#23-10-payload-features)
3. [Model 1: Supervised (preferred FT-Transformer + Random Forest fallback)](#3-model-1-supervised-preferred-ft-transformer--random-forest-fallback)
   - 3.0 [FT-Transformer (preferred, production 2026-05-04)](#30-ft-transformer-preferred-production-2026-05-04)
   - 3.1 [Random Forest (fallback)](#31-random-forest-fallback)
4. [Model 2: Isolation Forest (unsupervised)](#4-model-2-isolation-forest-unsupervised)
5. [Model 3: LSTM Autoencoder (temporal)](#5-model-3-lstm-autoencoder-temporal)
6. [Rules Engine (heuristic)](#6-rules-engine-heuristic)
7. [Ensemble Scorer: fusion and calibration](#7-ensemble-scorer-fusion-and-calibration)
8. [Adaptive weights (feedback loop)](#8-adaptive-weights-feedback-loop)
9. [MLflow integration](#9-mlflow-integration)
10. [Training procedures](#10-training-procedures)
   - 10.1 [Random Forest — initial training](#101-random-forest--initial-training)
   - 10.2 [Isolation Forest — initial training](#102-isolation-forest--initial-training)
   - 10.3 [LSTM Autoencoder — initial training](#103-lstm-autoencoder--initial-training)
11. [Retraining procedures](#11-retraining-procedures)
   - 11.1 [Retrain the Random Forest](#111-retrain-the-random-forest)
   - 11.2 [Retrain the Isolation Forest](#112-retrain-the-isolation-forest)
   - 11.3 [Retrain the LSTM Autoencoder](#113-retrain-the-lstm-autoencoder)
   - 11.4 [Versioning with MLflow (recommended process for production)](#114-versioning-with-mlflow-recommended-process-for-production)
12. [Model evaluation](#12-model-evaluation)
13. [Hyperparameter reference](#13-hyperparameter-reference)

---

## 1. ML pipeline overview

```
Network packet (Scapy)
        │
        ▼
┌─────────────────────────────────────────────────────────────┐
│               Feature Extraction (parallel)                 │
│                                                             │
│  FlowExtractor → 76 flow features (per 5-tuple flow)       │
│  HostExtractor → 18 host features (per source IP)          │
│  PayloadAnalyzer → 10 payload features (per flow)          │
│  JA3 Fingerprinter → MD5 hash of the TLS ClientHello       │
└──────────────┬──────────────────────────────────────────────┘
               │
               ▼
┌─────────────────────────────────────────────────────────────┐
│      Inference (on flow expiry, up to 5 engines)            │
│                                                             │
│  FT-T ─── 76 flow features ──────→ (attack_type, conf)     │  ← preferred
│  RF   ─── 76 flow features ──────→ (attack_type, conf)     │  ← fallback, no ckpt
│  IF   ─── 18 host features ──────→ anomaly_score [0,1]     │
│  LSTM ─── seq of 20 × 18 feat. ──→ reconstruction_error    │
│  Rules ── flow + payload + JA3 ──→ (1.0 if a rule fires)   │
│  Baseline ─ 18 host features ───→ anomaly_score [0,1]      │  ← trained live
└──────────────┬──────────────────────────────────────────────┘
               │ EngineScores
               ▼
┌─────────────────────────────────────────────────────────────┐
│               EnsembleScorer                                │
│                                                             │
│  weighted_avg(supervised, iforest, lstm, rules, baseline)  │
│  → +0.30 on a threat-intel hit; CRITICAL_RULES → 1.0       │
│  → temperature scaling (Platt)                             │
│  → ENSEMBLE_THRESHOLD (0.55)                               │
│  → severity (low/medium/high/critical)                     │
└─────────────────────────────────────────────────────────────┘
```

The ML models work on **different feature representations** and detect **complementary kinds of threat**:

| Model | Input | Detects | Requirement |
|---|---|---|---|
| FT-Transformer (preferred) | 76 flow features | 10 UNSW-NB15 classes | `unified_ft_transformer.pt` checkpoint |
| Random Forest (fallback) | 76 flow features | Known, named attacks | No FT-T checkpoint available |
| Isolation Forest | 18 host features | Volumetric/behavioural anomalies | Normal reference traffic |
| LSTM Autoencoder | 20×18 time sequences | Slow changes / beaconing | At least 2 h of normal traffic; not run when its ensemble weight is 0 |
| Baseline (IF + LSTM trained live) | 18 host features | Deviation from what is normal on this network | A window trained by `src/unsupervised/` (see [unsupervised.md](unsupervised.md)) |

---

## 2. Feature engineering

### 2.1 76 Flow Features (CICFlowMeter)

**File:** `src/features/flow_extractor.py`

The flow features reproduce the CICFlowMeter schema (76 columns, the same one used by the CIC redistribution of **UNSW-NB15** the models are trained on). The names in code are snake_case; CICFlowMeter CSVs use other names (`Flow Duration`, ...), so the mapping is by position.

Each flow is identified by the 5-tuple `(src_ip, dst_ip, src_port, dst_port, protocol)`. The first packet sets the "forward" direction (client→server); the rest are "backward".

**Full list in index order:**

```python
FLOW_FEATURE_NAMES = [
    # ── Duration and total counts ─────────────────────────────────────
    "flow_duration",          # Flow duration in seconds
    "tot_fwd_pkts",           # Packets in the forward direction
    "tot_bwd_pkts",           # Packets in the backward direction
    "totlen_fwd_pkts",        # Total forward bytes
    "totlen_bwd_pkts",        # Total backward bytes

    # ── Packet length statistics (forward) ───────────────────────────
    "fwd_pkt_len_max",        # Max forward length
    "fwd_pkt_len_min",        # Min forward length
    "fwd_pkt_len_mean",       # Mean forward length
    "fwd_pkt_len_std",        # Forward standard deviation

    # ── Packet length statistics (backward) ──────────────────────────
    "bwd_pkt_len_max",
    "bwd_pkt_len_min",
    "bwd_pkt_len_mean",
    "bwd_pkt_len_std",

    # ── Flow rates ────────────────────────────────────────────────────
    "flow_byts_s",            # Bytes/second over the whole flow
    "flow_pkts_s",            # Packets/second

    # ── Flow-level inter-arrival times (IAT) ─────────────────────────
    "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min",

    # ── Forward IAT ───────────────────────────────────────────────────
    "fwd_iat_tot", "fwd_iat_mean", "fwd_iat_std", "fwd_iat_max", "fwd_iat_min",

    # ── Backward IAT ──────────────────────────────────────────────────
    "bwd_iat_tot", "bwd_iat_mean", "bwd_iat_std", "bwd_iat_max", "bwd_iat_min",

    # ── TCP flags per direction ───────────────────────────────────────
    "fwd_psh_flags", "bwd_psh_flags",
    "fwd_urg_flags", "bwd_urg_flags",

    # ── Header lengths ────────────────────────────────────────────────
    "fwd_header_len", "bwd_header_len",

    # ── Packet rates per direction ────────────────────────────────────
    "fwd_pkts_s", "bwd_pkts_s",

    # ── Overall length statistics ─────────────────────────────────────
    "pkt_len_min", "pkt_len_max", "pkt_len_mean", "pkt_len_std", "pkt_len_var",

    # ── TCP flag counters ─────────────────────────────────────────────
    "fin_flag_cnt", "syn_flag_cnt", "rst_flag_cnt", "psh_flag_cnt",
    "ack_flag_cnt", "urg_flag_cnt", "cwr_flag_count", "ece_flag_cnt",

    # ── Ratios and averages ───────────────────────────────────────────
    "down_up_ratio",          # n_bwd / max(n_fwd, 1)
    "pkt_size_avg",           # Average packet size

    # ── Average segments ──────────────────────────────────────────────
    "fwd_seg_size_avg",       # Mean forward segment size
    "bwd_seg_size_avg",

    # ── Bulk transfer ─────────────────────────────────────────────────
    "fwd_byts_b_avg", "fwd_pkts_b_avg", "fwd_blk_rate_avg",
    "bwd_byts_b_avg", "bwd_pkts_b_avg", "bwd_blk_rate_avg",

    # ── Subflows ─────────────────────────────────────────────────────
    "subflow_fwd_pkts", "subflow_fwd_byts",
    "subflow_bwd_pkts", "subflow_bwd_byts",

    # ── Initial TCP windows ───────────────────────────────────────────
    "init_fwd_win_byts",      # TCP window size of the first forward packet
    "init_bwd_win_byts",      # TCP window size of the first backward packet

    # ── Packets carrying data ─────────────────────────────────────────
    "fwd_act_data_pkts",      # Forward packets with payload > 0
    "fwd_seg_size_min",       # Minimum forward segment size

    # ── Active/idle periods ───────────────────────────────────────────
    "active_mean", "active_std", "active_max", "active_min",
    "idle_mean",   "idle_std",   "idle_max",   "idle_min",
]
```

**Relevant extraction parameters:**

| Variable | Default | Description |
|---|---|---|
| `FLOW_TIMEOUT` | 120s | Time without packets before the flow is flushed |
| `ACTIVE_IDLE_THRESH` | 1.0s | Time gap that splits active/idle periods |
| `MAX_ACTIVE_FLOWS` | 50,000 | Ceiling of concurrent flows (when reached, the oldest flow is evicted) |
| `MIN_PACKETS_FOR_ML` | 10 | Defined in `src/config.py`, but no runtime code reads it |
| `MAX_PAYLOAD_SAMPLES` | 50 | Payload samples kept per flow |
| `PAYLOAD_SAMPLE_BYTES` | 4,096 | Bytes per payload sample |

**Invariant:** the extractor checks that the resulting vector has exactly 76 elements; if not, it returns `None` and the flow is not sent to the engines.

### Extension to 86 features (with payload)

When the retraining script is run with payload, the 10 `PAYLOAD_FEATURE_NAMES` are appended to the 76-feature vector, giving an 86-feature vector. The supervised engine detects the size automatically when it loads the model:

```python
n = _get_n_features(self._model)
self._expects_payload = (n == len(EXTENDED_FEATURE_NAMES))  # 76 + 10 = 86
```

This only applies to the Random Forest (`SupervisedEngine`). The FT-Transformer always uses the 76 flow features.

---

### 2.2 18 Host Features

**File:** `src/features/host_extractor.py`

The host features aggregate the behaviour of one source IP over a sliding window of its last `HOST_WINDOW_SIZE` (default: 100) packets. They are the input of the Isolation Forest, the LSTM Autoencoder and the baseline engine.

```python
HOST_FEATURE_NAMES = [
    # ── Statistical (6) ───────────────────────────────────────────────
    "packets_per_sec",         # 0: packets/second in the window
    "bytes_per_sec",           # 1: bytes/second
    "avg_packet_size",         # 2: mean packet size
    "packet_size_var",         # 3: packet size variance
    "total_packets",           # 4: total packets in the window
    "total_bytes",             # 5: total bytes in the window

    # ── Temporal (4) ──────────────────────────────────────────────────
    "iat_mean",                # 6: mean inter-arrival time
    "iat_std",                 # 7: IAT standard deviation
    "burst_rate",              # 8: packets in the last 5 s / 5
    "session_duration",        # 9: window duration (up to "now")

    # ── Protocol (3) ──────────────────────────────────────────────────
    "tcp_ratio",               # 10: fraction of TCP packets
    "udp_ratio",               # 11: fraction of UDP packets
    "icmp_ratio",              # 12: fraction of ICMP packets

    # ── Ports (2) ─────────────────────────────────────────────────────
    "unique_ports",            # 13: number of distinct destination ports
    "uncommon_port_ratio",     # 14: ports outside COMMON_PORTS / total

    # ── Payload (3) ───────────────────────────────────────────────────
    "avg_payload_entropy",     # 15: mean payload entropy (bytes)
    "avg_payload_size",        # 16: mean payload size
    "payload_size_var",        # 17: payload size variance
]
```

**Key implementation details:**

- **`burst_rate`** (index 8): counts the packets of the last 5 seconds and divides by 5. Very sensitive to bursts such as floods.
- **`unique_ports`** (index 13): distinct destination ports in the window. A port scan makes this value spike.
- **`avg_payload_entropy`** (index 15): Shannon entropy in bits per byte. Encrypted/compressed traffic has entropy ~7.5-8.0; plain text ~4.0-6.0.
- **Eviction**: when `MAX_TRACKED_IPS` (5,000) is reached, `HostExtractor` evicts the IP whose last packet is oldest. The LSTM has its own limit and evicts the IP with the shortest buffer.
- **Schema 2**: rates, totals and `session_duration` are computed over the sliding window of the last `HOST_WINDOW_SIZE` packets, not since the IP was first seen (see "Host feature schema" in [unsupervised.md](unsupervised.md)).

**`COMMON_PORTS`** used to compute `uncommon_port_ratio`:
```python
COMMON_PORTS = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 5432, 6379, 8080, 8443}
```

---

### 2.3 10 Payload Features

**File:** `src/features/payload_analyzer.py`

Extracted from the raw bytes of the flow's forward payload. They are passed to the supervised engine (if it was trained with 86 features) and to the rules engine.

**Indices 0–5: binary pattern flags**

| Index | Name | Regex pattern |
|---|---|---|
| 0 | `has_sqli` | `union select`, `drop table`, `' or `, `'='`, `'--`, `'; drop ...`, `xp_cmdshell`, etc. |
| 1 | `has_xss` | `<script`, `javascript:`, `onerror=`, `onload=`, `<img `, `<svg `, `alert(` |
| 2 | `has_cmdi` | A shell operator (`;`, `\|`, `&&`, backtick, `$(`) followed by a known command (`ls`, `cat`, `curl`, `bash`, ...) and a delimiter |
| 3 | `has_traversal` | `../`, `..\`, `%2e%2e%2f`, `%252e%252e` |
| 4 | `has_log4j` | `${jndi:`, `${env:`, `${sys:`, `${java:` |
| 5 | `has_shellshock` | `() { ...; }` (CVE-2014-6271) |

**Indices 6–9: numeric features**

| Index | Name | Description |
|---|---|---|
| 6 | `pattern_match_count` | Number of distinct pattern types that matched |
| 7 | `max_payload_entropy` | Maximum entropy over all the flow's payload samples |
| 8 | `mean_payload_length` | Mean payload length in the flow |
| 9 | `suspicious_char_ratio` | Ratio of suspicious characters (null bytes, control chars) |

**Bounded cost (there is no per-pattern timeout):**

- Only the first `PAYLOAD_SAMPLE_BYTES` (4096) of each packet are analysed, and at most `MAX_PAYLOAD_SAMPLES` (50) samples per flow.
- A single combined regex (`_PRESCREEN`) runs first; the six patterns are only tried if that pre-screen finds something.
- Payloads that look encrypted or compressed are skipped (`looks_encrypted()`: a TLS record header, or at least 256 bytes with entropy ≥ 7.0 bits/byte). SSH flows are skipped too (port 22 at either end, or an `SSH-` banner seen in the flow): their interactive packets are encrypted but too short for the entropy threshold.

---

## 3. Model 1: Supervised (preferred FT-Transformer + Random Forest fallback)

The supervised slot has two interchangeable implementations. Both
consume the same 76-feature CICFlowMeter flow vector and return
`(label, confidence)` from `predict()`, the only method the pipeline and
`POST /api/predict` use: the supervised score is `0.0` when the class is
benign and the confidence of the predicted class otherwise. Both also
have `anomaly_score()` (`1 − P(Benign)`, without a floor), but no runtime
path calls it. The registry picks the **FT-Transformer when a checkpoint
is available** and otherwise falls back to the Random Forest pipeline.
Both engines share the same interface, so `pipeline.py`, the ensemble and
the API work unchanged.

### 3.0 FT-Transformer (preferred, production 2026-05-04)

**Files:** `src/engines/ft_transformer_engine.py`, `src/models/ft_transformer.py`
**Local checkpoint:** `models/unified/unified_ft_transformer.pt`
**MLflow registry:** model `ml-ids-unified-ft-transformer`, stage `MLFLOW_FT_STAGE`

#### Architecture

FT-Transformer (Gorishniy et al., NeurIPS 2021) — per-feature affine
tokenizer + 3 Pre-LN transformer encoder blocks + linear head. About
1.6M parameters in total. Hyperparameters tuned with Optuna (25 trials,
TPESampler + MedianPruner):

```python
{'d_token': 256, 'n_blocks': 3, 'n_heads': 8, 'ff_factor': 2.0,
 'dropout': 0.0985, 'lr': 3.9e-4, 'weight_decay': 7.15e-5,
 'batch_size': 2048, 'class_weight': 'sqrt_inverse', 'use_focal': False}
```

**Architecture diagrams:** see
[`ML-IDS/docs/UNIFIED_MODEL_ARCHITECTURE.md`](https://github.com/RobertoDeLaCamara/ML-IDS/blob/main/docs/UNIFIED_MODEL_ARCHITECTURE.md)
(6 Mermaid diagrams: data flow, tokenizer, encoder block, parameter
budget, runtime integration, per-example attention).

#### Dataset and labels

Trained on the CIC redistribution of UNSW-NB15 (the folder is named
`CIC-IDS2017/` for historical reasons; the content is UNSW-NB15). 10
classes:

| id | label |
|---|---|
| 0 | Benign |
| 1 | Analysis |
| 2 | Backdoor |
| 3 | DoS |
| 4 | Exploits |
| 5 | Fuzzers |
| 6 | Generic |
| 7 | Reconnaissance |
| 8 | Shellcode |
| 9 | Worms |

The tuple is exposed as `UNIFIED_CLASS_LABELS` in
`cnds/src/models/ft_transformer.py`.

#### Metrics

- **Test F1 macro:** 0.6197 (full test split, 67k rows).
- **Reproducible smoke test:** 0.6194 with
  `scripts/smoke_test_ft_unified.py` (delta 0.0003).
- **Comparison:** XGBoost baseline 0.6095, default FT-T 0.5446. The
  +1.0 macro point gain comes mostly from minority classes
  (Backdoor 0.44→0.58, Generic 0.65→0.75, Worms 0.34→0.46).

#### Inference

```python
import numpy as np
from src.engines.ft_transformer_engine import FTTransformerEngine

engine = FTTransformerEngine()        # loads MLflow → local fallback
label, conf = engine.predict(flow_vec_76)         # ('DoS', 0.91)
score       = engine.anomaly_score(flow_vec_76)   # 1 - P(Benign); not used at runtime
```

Internal pipeline (bfloat16 autocast when CUDA is available):

```python
x = np.nan_to_num(x.astype(np.float32), nan=0, posinf=1e9, neginf=-1e9)
x = scaler.transform(x).astype(np.float32)
with torch.inference_mode():
    if cuda: with torch.amp.autocast('cuda', dtype=torch.bfloat16): logits = model(x)
    else:    logits = model(x)
    if FT_TEMPERATURE != 1.0:
        logits = logits / FT_TEMPERATURE   # temperature scaling — reduce over-confidence
probs = logits.softmax(-1)
```

##### Note on temperature scaling

Transformer classifiers tend to be systematically over-confident: their top probabilities cluster near 1.0 even for ambiguous flows. `FT_TEMPERATURE=2.0` divides the logits by 2 before the softmax, smoothing the probability distribution (the typical top confidence drops from ~0.97 to ~0.85). This improves ensemble calibration: the supervised engine no longer dominates the weighted score on every flow.

To disable it: `FT_TEMPERATURE=1.0`. To calibrate it empirically, plot the histogram of `P(predicted_class)` over known-benign traffic — if the mode is above 0.90, raise the temperature; if the 50th percentile falls below 0.60 on known attacks, lower it.

#### Loading chain (priority order)

| Priority | Source | When |
|---|---|---|
| 1 | MLflow registry | `MLFLOW_TRACKING_URI` set and the artifact registered |
| 2 | `models/unified/unified_ft_transformer.pt` + `unified_scaler.pkl` | Local checkpoint copied from ML-IDS |

If neither is available the engine disables itself and the registry falls
back to the Random Forest described below. When `FT_NPU_URL` is set, the
NPU offload is probed before both (see the table below).

#### Environment variables

| Variable | Default | Description |
|---|---|---|
| `FT_MODEL_FILE` | `unified/unified_ft_transformer.pt` | Path relative to `MODELS_DIR` |
| `FT_SCALER_FILE` | `unified/unified_scaler.pkl` | Paired StandardScaler |
| `FT_USE_GPU` | `false` | CUDA inference when available |
| `FT_NPU_URL` | _(empty)_ | Optional HTTP NPU offload server (`http://<host>:8090`, `/health` + `/v1/cnds/predict`); needs no local `torch` and falls back to MLflow/local if it does not answer (Hopfield novelty is off in NPU mode) |
| `FT_TEMPERATURE` | `2.0` | Temperature scaling factor applied to the logits before the softmax (T > 1 reduces over-confidence; 1.0 disables it). See the [calibration note](#note-on-temperature-scaling). |
| `MLFLOW_FT_REGISTRY_NAME` | `ml-ids-unified-ft-transformer` | Name of the registered model in MLflow |
| `MLFLOW_FT_STAGE` | `None` | MLflow stage the version is taken from (by default the `None` stage, that of newly registered versions) |

#### Smoke test and validation

```bash
# Reproduce the F1 macro on the full test split (~64 s on CPU)
python scripts/smoke_test_ft_unified.py --device cpu --data-dir /path/to/dataset

# Integration tests (loading, predictions, dataset-driven validation)
pytest tests/test_ft_transformer_engine.py -v   # 7 tests

# Live runbook (manual hping3/nmap, needs root and an iface):
# doc/UNIFIED_FT_LIVE_RUNBOOK.md
```

---

### 3.1 Random Forest (fallback)

**File:** `src/engines/supervised.py`
**Model:** `models/rf_model.joblib` (full, not versioned) or `models/rf_lite_model.joblib` (shipped in the repo)

### Model architecture

The joblib holds a `sklearn.pipeline.Pipeline` with four stages (`scripts/train_rf.py`):

```
Pipeline
├── ("clip")       → ClipNegativeTransformer    — clips negative values
├── ("log1p")      → SelectiveLog1pTransformer  — log1p on highly skewed features (|skew| > 5)
├── ("scaler")     → StandardScaler             — z-score normalisation
└── ("classifier") → RandomForestClassifier
```

Because the preprocessing lives inside the Pipeline, at inference the features are transformed with the parameters of the training set, not with those of the live traffic.

### Training dataset: UNSW-NB15 (CIC redistribution)

The Random Forest is trained on the same dataset as the FT-Transformer: the Canadian Institute for Cybersecurity redistribution of **UNSW-NB15** (~447k labelled flows, 76 CICFlowMeter features, 10 classes; the local folder is called `CIC-IDS2017/` for historical reasons). `train_rf.py` expects two files in `--data-dir`: `Data.csv` (the 76 features) and `Label.csv` (a `Label` column with the class index).

The classes are those of the table in section 3.0 (`Benign`, `Analysis`, `Backdoor`, `DoS`, `Exploits`, `Fuzzers`, `Generic`, `Reconnaissance`, `Shellcode`, `Worms`). No shipped model emits CIC-IDS2017 labels (`PortScan`, `DoS Hulk`, `SSH-Patator`, ...).

**Imbalance:** `Benign` is ~80 % of the samples. `train_rf.py` oversamples the minority classes with SMOTE (disabled with `--no-smote`) and makes a stratified split.

### Training hyperparameters

| Parameter | Full model (`train_rf.py`) | Lite model (`--lite`) |
|---|---|---|
| `n_estimators` | 200 (`--estimators`) | 25 |
| `max_depth` | 20 (`--max-depth`) | 10 |
| `min_samples_leaf` / `min_samples_split` | 2 / 5 | 2 / 5 |
| Samples | all (~447k) | 50,000 stratified, no SMOTE |
| `test_size` | 0.20 (`--test-size`) | 0.20 |

These are the script defaults. The full model described by `models/rf_model_meta.json` (`cnds-supervised` v2) was trained with `--estimators 100`. The lite model (1.6 MB, accuracy 0.91 according to `models/rf_lite_model_meta.json`) is the one shipped in the repository. `scripts/retrain_with_payload.py` is a different script: it trains a `StandardScaler` + `RandomForestClassifier` Pipeline (100 trees by default, `--n-estimators`) on 86 features from a CSV with a `Label` column.

### Inference

```python
def predict(self, flow_features, payload_features=None):
    # Build the vector
    vec = flow_features  # shape (76,)
    if self._expects_payload and payload_features is not None:
        vec = np.concatenate([flow_features, payload_features])  # shape (86,)

    vec = vec.ravel().reshape(1, -1)
    label = self._model.predict(vec)[0]       # predicted class
    proba = self._model.predict_proba(vec)[0]  # per-class probabilities
    confidence = float(proba.max())            # confidence = probability of the winning class
    return str(label), confidence
```

**Conversion to an ensemble score** (in `src/pipeline.py` and `routers/predict.py`):
- If the label is benign (`is_benign(label)`, case-insensitive) → `score = 0.0`
- Otherwise → `score = confidence` (the probability of the attack class)

`anomaly_score()` (1 − P(Benign), without a floor) is only used by the offline evaluation (`scripts/eval_engines.py`); it is not called at runtime.

### Loading and degradation

Loading order in `SupervisedEngine._load()`:

1. MLflow registry (`cnds-supervised`, stage `Production`), if `MLFLOW_TRACKING_URI` is set.
2. `models/rf_model.joblib` (`RF_MODEL_FILE`), the full model trained locally.
3. `models/rf_lite_model.joblib`, the lite model shipped in the repo.
4. If there is none, the engine stays disabled (`is_available = False`).

Local joblibs are loaded with `model_integrity.load_joblib()`, which, depending on `MODEL_INTEGRITY_MODE`, checks the file against `models/MANIFEST.sha256`.

---

## 4. Model 2: Isolation Forest (unsupervised)

**Files:** `src/engines/isolation_forest.py`
**Models:** `models/isolation_forest.joblib` + `models/if_scaler.joblib` (not shipped in the repo; `scripts/generate_demo_models.py` creates demo ones from synthetic data). With MLflow configured, `cnds-isolation_forest` in stage `Production` is tried first.

### Theory

Isolation Forest detects anomalies on the premise that **anomalous points are easier to isolate** than normal ones. It builds random isolation trees and measures how many splits are needed to isolate each point. Points that need few splits get a very negative `decision_function` → anomaly.

### Training dataset

Unlike the RF, the IF **needs no labels**. It is trained on normal traffic only (baseline):

```
Minimum requirement:
  - 30–60 minutes of traffic representative of the network
  - Captured during normal working hours (not during incidents)
  - Enough diversity: HTTP, HTTPS, DNS, NTP, backup traffic, etc.
  - The IPs you want to monitor must appear in the baseline
```

**What goes into the baseline?**

| Include | Exclude |
|---|---|
| Normal web browsing | Vulnerability scans |
| Usual file transfers | Unusually large backups |
| Regular DNS traffic | Load tests |
| Connections to known cloud services | Staging/CI traffic that does not apply to production |

### Normalisation: `if_scaler.joblib`

The IF uses the 18 host features in their original scale (packets/sec, bytes/sec, etc.), whose magnitudes differ widely. The `StandardScaler` normalises them to mean=0, std=1 before the IF:

```python
if self._scaler is not None:
    vec = self._scaler.transform(vec)  # z-score: (x - μ) / σ
```

The scaler **must be trained on the same dataset** as the IF. If you train a new IF, train a new scaler on the same data too.

### Score normalisation: sigmoid with steepness=5

```python
raw = float(self._model.decision_function(vec)[0])
# raw > 0 → normal; raw < 0 → anomaly
score = 1.0 / (1.0 + np.exp(5.0 * raw))
```

This mapping has an important property: the **steepest slope** (highest sensitivity) is at `raw = 0`, exactly the IF decision boundary. Values of `raw = ±0.5` already give scores close to 0 or 1.

**The mapping at a glance:**

| raw (decision_function) | score (anomaly) |
|---|---|
| -1.0 | ~0.99 |
| -0.5 | ~0.92 |
| -0.2 | ~0.73 |
|  0.0 | 0.50 |
| +0.2 | ~0.27 |
| +0.5 | ~0.08 |
| +1.0 | ~0.01 |

### The `contamination` parameter

The `contamination` parameter of `IsolationForest` sets which fraction of the training dataset is assumed anomalous. For a pure baseline of normal traffic, `contamination=0.01` (1%) is recommended. Higher values make the model more aggressive.

---

## 5. Model 3: LSTM Autoencoder (temporal)

**File:** `src/engines/lstm_autoencoder.py`
**Models:** `models/lstm_autoencoder.pt` (PyTorch) + `models/lstm_config.json`

### Architecture

The model is an LSTM-based sequence-to-sequence autoencoder:

```
Input: (batch=1, seq_len=20, n_features=18)
         │
         ▼
┌─────────────────────────────────┐
│ Encoder                         │
│  LSTM(input=18, hidden=64,      │
│       num_layers=2,             │
│       dropout=0.2)              │
│  → Linear(64 → 32) per step     │
└──────────────┬──────────────────┘
               │ latent representation
               ▼
┌─────────────────────────────────┐
│ Decoder                         │
│  LSTM(input=32, hidden=64,      │
│       num_layers=2,             │
│       dropout=0.2)              │
│  → Linear(64 → 18)             │
│  → Output: (1, 20, 18)         │
└─────────────────────────────────┘
```

**Contents of `models/lstm_config.json`** (shipped in the repo; the `.pt` weights file is not):

```json
{
  "sequence_length": 20,
  "hidden_dim":      64,
  "latent_dim":      32,
  "num_layers":      2,
  "dropout":         0.2,
  "n_features":      18,
  "reconstruction_threshold": 2.9730082154273987
}
```

This file and the weights that `scripts/generate_demo_models.py` writes come from a demo run on random data (the threshold is 3 × the MSE on `randn` input). On real traffic those weights saturate at 1.0, which is why `.env.example` sets `WEIGHT_LSTM=0.00`.

### Per-IP buffers

The LSTM does not process individual packets; it keeps a **FIFO queue per source IP**:

```python
self._buffers: dict[str, deque] = defaultdict(
    lambda: deque(maxlen=self._seq_len)  # maxlen=20
)
```

- Every time a flow from IP `X` expires, its 18-host-feature vector is appended to the deque (one vector per flow, not per packet).
- The deque has `maxlen=20` → the oldest features are dropped automatically.
- When the deque is **full** (exactly 20 vectors), the autoencoder runs.

**Cold start:** the first 19 flows of any new IP produce no real LSTM score: `anomaly_score()` returns `0.0`, and that zero enters the blend with the full LSTM weight. The weight is only redistributed when the engine is unavailable (no model loaded).

**Weight 0:** when the LSTM has no weight in any blend (`WEIGHT_LSTM=0` and no `ATTACK_TYPE_WEIGHTS` override above 0), the pipeline and `POST /api/predict` do not run it at all (`EnsembleScorer.has_weight("lstm")`): its score stays `None` and it is left out of `active_engines` and of the alert's `engine_scores`.

**Eviction:** when `len(self._buffers) >= MAX_TRACKED_IPS`, the IP with the shortest buffer (least data) is evicted:

```python
victim = min(self._buffers, key=lambda k: len(self._buffers[k]))
del self._buffers[victim]
```

### Inference and scoring

```python
def anomaly_score(self, ip: str) -> float:
    buf = self._buffers.get(ip)
    if buf is None or len(buf) < self._seq_len:
        return 0.0  # cold start

    seq = np.array(list(buf), dtype=np.float32)  # shape (20, 18)
    x = torch.tensor(seq).unsqueeze(0)            # shape (1, 20, 18)

    with torch.no_grad():
        reconstructed = self._model(x)

    # Reconstruction error = MSE between input and output
    error = float(torch.mean((x - reconstructed) ** 2).item())

    # Normalise with reconstruction_threshold from lstm_config.json
    score = min(error / max(self._threshold, 1e-9), 1.0)
    return float(score)
```

**Reconstruction threshold:** the `reconstruction_threshold` key of `lstm_config.json` (2.973 in the shipped file; 0.1 if the key is missing) is the normalisation point: an error equal to or above it gives score=1.0 and smaller errors give scores in (0, 1). The engine does not read a key called `threshold`.

### Training dataset

```
Minimum requirement: 2 hours of normal traffic
Recommended:         8+ hours covering day/night variations
Format:              Sequences of 18 host features per IP, ordered by time
```

Training minimises the MSE loss between input and reconstruction:
```
Loss = MSE(x, decoder(encoder(x)))
```

The model has converged when it can faithfully reproduce normal sequences. Set the threshold to the **95th–99th percentile of the validation reconstruction error** to calibrate the sensitivity.

---

## 6. Rules Engine (heuristic)

**File:** `src/engines/rules.py`

The rules engine has no learned parameters but it has **configurable thresholds** that act as operational hyperparameters:

| Rule | Condition | Configurable threshold |
|---|---|---|
| `icmp_flood` | `n_fwd > ICMP_FLOOD_THRESHOLD` (proto=ICMP) | `ICMP_FLOOD_THRESHOLD=50` |
| `syn_scan` | `syn_flag_cnt > PORT_SCAN_THRESHOLD AND fwd_act_data_pkts < 5` | `PORT_SCAN_THRESHOLD=20` |
| `port_scan` | one source starts TCP connections (SYN without ACK) to >= `HOST_SCAN_PORTS` distinct destination ports of one target within `HOST_SCAN_WINDOW_SECS` (`ScanTracker`, decided across flows) | `HOST_SCAN_PORTS=15`, `HOST_SCAN_WINDOW_SECS=60`, `HOST_SCAN_ALLOWLIST` |
| `brute_force` | one source starts >= `HOST_BRUTE_CONNS` distinct TCP connections (distinct source ports) to one watched service port within `HOST_BRUTE_WINDOW_SECS` (`BruteForceTracker`, decided across flows) | `HOST_BRUTE_CONNS=15`, `HOST_BRUTE_WINDOW_SECS=60`, `HOST_BRUTE_PORTS`, `HOST_BRUTE_ALLOWLIST` |
| `dns_burst` | one source asks one resolver for >= `HOST_DNS_QNAMES` distinct names under one parent domain within `HOST_DNS_WINDOW_SECS` (`DnsBurstTracker`, decided across flows) | `HOST_DNS_QNAMES=40`, `HOST_DNS_WINDOW_SECS=10`, `HOST_DNS_ALLOWLIST` |
| `large_payload` | `max(fwd_lengths) > LARGE_PAYLOAD_BYTES` | `LARGE_PAYLOAD_BYTES=10000` |
| `payload:*` | Any match of the 6 payload patterns | — (fixed regexes) |
| `asymmetric_upload` | more than 10 forward packets, at least 1 backward and `sum(fwd_bytes) / max(sum(bwd_bytes),1) > 50` | Hardcoded ratio=50 |
| `malicious_ja3` | `ja3_hash in malicious_set` | List in `MALICIOUS_JA3_FILE` |

The rules listed in `CRITICAL_RULES` (by default the six `payload:*` rules, `malicious_ja3`, `syn_scan`, `port_scan`, `brute_force` and `dns_burst`) force the score to 1.0 and raise an alert regardless of the weighted blend.

**Note:** the defaults are **more conservative** than they look. For example, `ICMP_FLOOD_THRESHOLD=50` means 50 packets in the accumulated flow, not 50 per second. On networks with a lot of legitimate ICMP (Nagios monitoring, etc.), raise it to 200–500.

---

## 7. Ensemble Scorer: fusion and calibration

**File:** `src/ensemble/scorer.py`

### Base weights

```python
_BASE_WEIGHTS = {
    "supervised":       WEIGHT_SUPERVISED,    # 0.30 (config.py default; .env.example: 0.40)
    "isolation_forest": WEIGHT_IFOREST,       # 0.20 (.env.example: 0.10)
    "lstm":             WEIGHT_LSTM,          # 0.10 (.env.example: 0.00)
    "rules":            WEIGHT_RULES,         # 0.25 (.env.example: 0.20)
    "baseline":         WEIGHT_BASELINE,      # 0.15 (.env.example: 0.30)
}
```

**Validation in config.py:** the weights must add up to 1.0 ± 0.01. Otherwise the system fails at startup with `ConfigurationError`.

### Dynamic redistribution

When an engine is unavailable (its score is `None`; a `0.0` counts as available), its weight is spread proportionally over the others:

```python
total_base = sum(base_weights.get(e, 0.0) for e in available)
weights = {e: base_weights.get(e, 0.0) / total_base for e in available}
```

**Example — supervised engine unavailable:**
```
Before: supervised=0.30, iforest=0.20, lstm=0.10, rules=0.25, baseline=0.15
total_available = 0.20 + 0.10 + 0.25 + 0.15 = 0.70
After:  iforest=0.20/0.70≈0.29, lstm=0.10/0.70≈0.14, rules=0.25/0.70≈0.36, baseline=0.15/0.70≈0.21
```

### Per-attack-type weights (`ATTACK_TYPE_WEIGHTS`)

Configured in `.env`:
```
ATTACK_TYPE_WEIGHTS={"DoS": {"supervised": 0.60, "rules": 0.20}, "Reconnaissance": {"rules": 0.50}}
```

This tunes the ensemble sensitivity **per attack class** without retraining the models. The overrides replace the base weights of the engines they name only when the supervised engine classifies the traffic with that `attack_type` (the key must match the label the model emits: UNSW-NB15 classes with the shipped models). They are not checked to add up to 1.0; they are renormalised over the engines that have a score.

### Temperature calibration (Platt scaling)

```python
def _calibrate(score: float, temperature: float) -> float:
    if temperature == 1.0 or score <= 0.0 or score >= 1.0:
        return score
    logit = math.log(score / (1.0 - score))  # log(p/(1-p))
    scaled = logit / max(temperature, 1e-9)
    return 1.0 / (1.0 + math.exp(-scaled))   # sigmoid
```

**Effect of `CALIBRATION_TEMPERATURE`:**

| Temperature | Effect | When to use it |
|---|---|---|
| `< 1.0` | Sharpening: scores move towards 0 or 1 | High confidence bar, few FPs accepted |
| `= 1.0` | No change (default) | The ensemble is already well calibrated |
| `> 1.0` | Softening: scores move towards 0.5 | Over-confident model, many FPs |

To calibrate empirically, plot the histogram of scores on normal traffic: if the mode is above 0.4, raise the temperature; if it is below 0.2, lower it.

### Severity

```python
def severity_from_score(score: float, attack_type: str | None = None) -> str:
    # Boost to critical for severe attack types
    if attack_type and not is_benign(attack_type):
        critical_types = {"DDoS", "DoS", "Infiltration", "Web Attack"}
        if any(t in attack_type for t in critical_types) and score >= 0.70:
            return "critical"

    if score >= 0.85:   return "critical"
    if score >= 0.70:   return "high"
    if score >= 0.55:   return "medium"
    return "low"
```

DoS, Infiltration and Web Attack have a lower bar for `critical` (0.70 instead of 0.85), reflecting their larger operational impact.

---

## 8. Adaptive weights (feedback loop)

**File:** `src/enrichment/adaptive_weights.py`

### Mechanism

The system computes suggested weights from the analysts' labels. An acknowledged alert counts as a false positive if its `label` is `fp` or its notes contain "false positive"; any other acknowledged alert counts as a true positive. The computation covers four engines (`supervised`, `isolation_forest`, `lstm`, `rules`); the baseline is not included.

**Relative contribution formula:**
```python
for e in engine_names:
    contribution = scores.get(e, 0.0) / total  # proportional contribution
    if is_fp:
        fp_contrib[e] += contribution
    else:
        tp_contrib[e] += contribution
```

**New weights with Laplace smoothing:**
```python
for e in engine_names:
    tp = tp_contrib[e] + 1.0  # +1 to avoid division by zero
    fp = fp_contrib[e] + 1.0
    weights[e] = tp / (tp + fp)  # precision-like score per engine

# Normalise to sum=1
total = sum(weights.values())
weights = {e: w / total for e, w in weights.items()}
```

**Requirements to enable it:**

| Parameter | Default | Description |
|---|---|---|
| `ADAPTIVE_WEIGHTS_ENABLED` | `false` | Enable the mechanism |
| `ADAPTIVE_MIN_SAMPLES` | 100 | Minimum labelled alerts before weights are computed |

### Operational flow

```
1. Enable: ADAPTIVE_WEIGHTS_ENABLED=true in .env

2. Analysts label alerts for 2–4 weeks:
   PATCH /api/alerts/{id} {"label": "fp", "notes": "NAS backup", "acknowledged": true}
   PATCH /api/alerts/{id} {"label": "tp", "notes": "confirmed DoS", "acknowledged": true}

3. After 100+ samples:
   GET /api/adaptive-weights
   → {"status": "ok", "weights": {"supervised": 0.31, "isolation_forest": 0.17, "lstm": 0.27, "rules": 0.25}}
   (before the minimum is reached: {"status": "insufficient_data", "weights": null})

4. Apply them by hand in .env, leaving room for WEIGHT_BASELINE so that the
   five weights add up to 1.0:
   WEIGHT_SUPERVISED=0.27
   WEIGHT_IFOREST=0.14
   ...

5. Restart CNDS to apply the new weights.
```

**Important limitation:** the current mechanism is **not automatic** — the suggested weights must be applied by hand. This is on purpose: ensemble weights are an operational decision a human should review before rolling it out.

---

## 9. MLflow integration

**File:** `src/mlflow_registry.py`

### Configuration

```bash
MLFLOW_TRACKING_URI=http://mlflow-server:5050   # MLflow server (empty = disabled)
MLFLOW_REGISTRY_NAME=cnds                        # Model name prefix in the registry
```

When `MLFLOW_TRACKING_URI` is empty, all MLflow functionality is silently disabled and the engines load from local files.

### Registered models

These models are registered under names with the `cnds-` prefix (`MLFLOW_REGISTRY_NAME`):

| Engine | Registry name | Load function |
|---|---|---|
| Random Forest | `cnds-supervised` | `mlflow.sklearn.load_model()` |
| Isolation Forest | `cnds-isolation_forest` | `mlflow.sklearn.load_model()` |
| LSTM Autoencoder | `cnds-lstm` | `mlflow.pytorch.load_model()` |
| FT-Transformer | `ml-ids-unified-ft-transformer` (`MLFLOW_FT_REGISTRY_NAME`) | download of the `.pt` bundle |
| Baseline (live IF + LSTM) | `cnds-unsupervised-baseline` | artifacts from `src/unsupervised/` |

### Registering a trained model

```python
from src.mlflow_registry import log_model, log_pytorch_model

# Random Forest / Isolation Forest (scikit-learn)
log_model(
    model         = pipeline,             # scikit-learn Pipeline or model
    artifact_path = "rf_model",
    model_name    = "supervised",         # → registered as "cnds-supervised"
    metrics       = {                     # optional training metrics
        "accuracy": ...,              # values from your training run
        "f1_weighted": ...,
    }
)

# LSTM Autoencoder (PyTorch)
log_pytorch_model(
    model         = lstm_model,
    artifact_path = "lstm_autoencoder",
    model_name    = "lstm",
    metrics       = {
        "threshold": ...,             # values from your training run
    }
)
```

### Version lifecycle

MLflow keeps several versions per model. `load_latest()` loads the `"Production"` stage by default:

```python
model_uri = f"models:/{MLFLOW_REGISTRY_NAME}-{model_name}/Production"
```

**Promoting a new version:**
1. Train the new model.
2. Register it with `log_model()` (creates version N in stage "None").
3. In the MLflow UI or CLI: move version N to "Staging".
4. Validate it with `pcap_replay.py` on reference traffic.
5. Move it to "Production". CNDS loads the new model on the next restart (the RF, IF and LSTM engines only query MLflow at startup).
6. Archive the previous version.

---

## 10. Training procedures

### 10.1 Random Forest — initial training

**Script:** `scripts/train_rf.py`

**Step 1: Get the dataset**

The script expects the CIC redistribution of UNSW-NB15 in a directory with two files: `Data.csv` (the 76 CICFlowMeter columns, in the same order as `FLOW_FEATURE_NAMES`) and `Label.csv` (a `Label` column with integers 0-9, which the script maps to `Benign`, `Analysis`, `Backdoor`, `DoS`, `Exploits`, `Fuzzers`, `Generic`, `Reconnaissance`, `Shellcode`, `Worms`). Columns are taken by position, not by name.

**Step 2: Train**

```bash
# SMOTE needs imbalanced-learn, which is not in requirements.txt
pip install imbalanced-learn        # or use --no-smote

python scripts/train_rf.py --data-dir /path/to/CIC-UNSW-NB15
```

`--data-dir` is required. If SMOTE is requested and `imbalanced-learn` is not installed, the script exits with a message naming the package and `--no-smote`.

The script clips negatives to 0, applies `log1p` to the features with |skewness| > 5, scales with `StandardScaler`, oversamples the minority classes with SMOTE (train split only) and trains a `RandomForestClassifier(class_weight="balanced")`. It saves the whole `Pipeline` to `<output-dir>/rf_model.joblib`, so `SupervisedEngine` needs no separate scaler. If `MLFLOW_TRACKING_URI` (or `--mlflow-uri`) is set, it also logs the run to MLflow.

| Option | Default | Description |
|---|---|---|
| `--data-dir` | (required) | Directory with `Data.csv` and `Label.csv` |
| `--output-dir` | `models` | Where `rf_model.joblib` is written (overwrites the existing one) |
| `--estimators` | 200 | Trees |
| `--max-depth` | 20 | Maximum depth (`None` = unlimited) |
| `--test-size` | 0.20 | Test fraction |
| `--jobs` | -1 | Cores |
| `--no-smote` | — | Skip oversampling |
| `--lite` | — | The model shipped in the repo: stratified sample of 50k rows, 25 trees, depth 10, no SMOTE; writes `rf_lite_model.joblib` |

**Step 3 (optional): Extended model with payload (86 features)**

```bash
python scripts/retrain_with_payload.py \
    --dataset combined_with_payload.csv \
    --output models/rf_model_v2.joblib \
    --n-estimators 200
```

Unlike `train_rf.py`, this script selects columns **by name**: the CSV must have the 76 columns named like `FLOW_FEATURE_NAMES` (snake_case, not the original CICFlowMeter names) and a text `Label` column. Missing payload columns (out of the 10) are filled with zeros. The pipeline is only `StandardScaler` + Random Forest (no clipping, `log1p` or SMOTE). Defaults: `--n-estimators 100`, `--test-size 0.2`, `--random-state 42`.

---

### 10.2 Isolation Forest — initial training

The repository has no script that trains the static IF from real traffic. `scripts/generate_demo_models.py` generates one from synthetic data (50 trees, `contamination=0.05`) for demos only. The supported way to learn a network's normal traffic is the live baseline pipeline (`src/unsupervised/`, see [unsupervised.md](unsupervised.md)), which trains its own IF + LSTM without intervention. The steps below are an indicative manual procedure to produce `isolation_forest.joblib` and `if_scaler.joblib`.

**Step 1: Capture a baseline**

```bash
# Capture normal traffic (30–60 minutes minimum)
sudo tcpdump -i eth0 -w baseline_normal.pcap -G 3600 -W 1
```

**Step 2: Extract host features from the baseline**

```python
# Sketch: there is no equivalent script in the repo. At runtime the host vector
# is computed when each flow expires; here it is sampled every 50 packets.
import numpy as np
from scapy.all import PcapReader
from src.features.host_extractor import HostExtractor

extractor = HostExtractor()
vectors = []
with PcapReader("baseline_normal.pcap") as pcap:
    for i, pkt in enumerate(pcap):
        ts = float(pkt.time)
        ip = extractor.process_packet(pkt, ts)
        if ip and i % 50 == 0:
            vec = extractor.extract_features(ip, now=ts)   # None with fewer than 3 packets
            if vec is not None:
                vectors.append(vec)

X_baseline = np.array(vectors, dtype=np.float32)  # shape (N, 18)
```

**Step 3: Train the IF + scaler**

```python
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from joblib import dump
import numpy as np

X = X_baseline  # normal traffic only, shape (N, 18)

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

model = IsolationForest(
    n_estimators  = 100,
    contamination = 0.01,   # 1% of points assumed anomalous
    random_state  = 42,
    n_jobs        = -1,
)
model.fit(X_scaled)

dump(model,  'models/isolation_forest.joblib')
dump(scaler, 'models/if_scaler.joblib')
print(f"IF trained on {len(X)} samples")
print(f"Decision offset: {model.offset_:.4f}")
```

---

### 10.3 LSTM Autoencoder — initial training

**Step 1: Prepare sequences**

```python
import numpy as np

# X_host_features: array (N, 18) of host features ordered by time, normal traffic only
# SEQ_LEN = 20 time steps per sequence

def make_sequences(X, seq_len=20):
    """Build sliding windows of length seq_len."""
    sequences = []
    for i in range(len(X) - seq_len + 1):
        sequences.append(X[i:i+seq_len])
    return np.array(sequences, dtype=np.float32)  # shape (N-19, 20, 18)

sequences = make_sequences(X_host_features)  # shape (N-19, 20, 18)
```

**Step 2: Define the architecture**

The class lives in `src/engines/lstm_model.py`; to train, `from src.engines.lstm_model import LSTMAutoencoder` is enough. It is reproduced here for reference:

```python
import torch
import torch.nn as nn

class LSTMAutoencoder(nn.Module):
    def __init__(self, n_features=18, hidden_dim=64, latent_dim=32, num_layers=2, dropout=0.2):
        super().__init__()
        self.seq_len    = 20
        self.n_features = n_features

        self.encoder = nn.LSTM(
            input_size  = n_features,
            hidden_size = hidden_dim,
            num_layers  = num_layers,
            dropout     = dropout if num_layers > 1 else 0,
            batch_first = True,
        )
        self.latent = nn.Linear(hidden_dim, latent_dim)

        self.decoder = nn.LSTM(
            input_size  = latent_dim,
            hidden_size = hidden_dim,
            num_layers  = num_layers,
            dropout     = dropout if num_layers > 1 else 0,
            batch_first = True,
        )
        self.output_layer = nn.Linear(hidden_dim, n_features)

    def forward(self, x):
        # x: (batch, seq_len, n_features)
        enc_out, _ = self.encoder(x)              # (batch, seq_len, hidden_dim)
        latent = self.latent(enc_out)              # (batch, seq_len, latent_dim)
        dec_out, _ = self.decoder(latent)          # (batch, seq_len, hidden_dim)
        return self.output_layer(dec_out)          # (batch, seq_len, n_features)
```

**Step 3: Train**

```python
from torch.utils.data import DataLoader, TensorDataset, random_split
import json
from src.engines.lstm_model import LSTMAutoencoder

# Parameters
HIDDEN_DIM  = 64
LATENT_DIM  = 32
NUM_LAYERS  = 2
DROPOUT     = 0.2
EPOCHS      = 50
BATCH_SIZE  = 64
LR          = 1e-3
DEVICE      = "cuda" if torch.cuda.is_available() else "cpu"

X_tensor = torch.tensor(sequences)  # (N, 20, 18)
dataset  = TensorDataset(X_tensor)

val_size   = int(0.1 * len(dataset))
train_size = len(dataset) - val_size
train_ds, val_ds = random_split(dataset, [train_size, val_size])

train_loader = DataLoader(train_ds, batch_size=BATCH_SIZE, shuffle=True)
val_loader   = DataLoader(val_ds,   batch_size=BATCH_SIZE, shuffle=False)

model     = LSTMAutoencoder(hidden_dim=HIDDEN_DIM, latent_dim=LATENT_DIM,
                             num_layers=NUM_LAYERS, dropout=DROPOUT).to(DEVICE)
optimizer = torch.optim.Adam(model.parameters(), lr=LR)
criterion = nn.MSELoss()

best_val_loss = float('inf')
for epoch in range(EPOCHS):
    model.train()
    train_loss = 0.0
    for (batch,) in train_loader:
        batch = batch.to(DEVICE)
        optimizer.zero_grad()
        output = model(batch)
        loss   = criterion(output, batch)
        loss.backward()
        optimizer.step()
        train_loss += loss.item()

    model.eval()
    val_errors = []
    with torch.no_grad():
        for (batch,) in val_loader:
            batch    = batch.to(DEVICE)
            output   = model(batch)
            errors   = torch.mean((output - batch) ** 2, dim=(1, 2))
            val_errors.extend(errors.cpu().numpy().tolist())

    val_mse = np.mean(val_errors)
    if val_mse < best_val_loss:
        best_val_loss = val_mse
        best_val_errors = val_errors
        # The engine loads with load_state_dict(weights_only=True): save the weights only
        torch.save(model.state_dict(), 'models/lstm_autoencoder.pt')

    if (epoch + 1) % 10 == 0:
        print(f"Epoch {epoch+1}/{EPOCHS} — val_mse={val_mse:.6f}")

# Threshold: 99th percentile of the validation reconstruction error (best epoch)
threshold = float(np.percentile(best_val_errors, 99))
print(f"Reconstruction threshold (p99): {threshold:.6f}")

# Save the config
config = {
    "sequence_length": 20,
    "hidden_dim":      HIDDEN_DIM,
    "latent_dim":      LATENT_DIM,
    "num_layers":      NUM_LAYERS,
    "dropout":         DROPOUT,
    "n_features":      18,
    "reconstruction_threshold": threshold,   # the engine only reads this key
}
with open('models/lstm_config.json', 'w') as f:
    json.dump(config, f, indent=2)
print("Config saved: models/lstm_config.json")
```

After training on your own traffic, give the LSTM a weight above 0 (`WEIGHT_LSTM`, rebalancing the other weights so the five add up to 1.0); with weight 0 the engine is not run.

---

## 11. Retraining procedures

### When to retrain?

| Signal | Model affected | Action |
|---|---|---|
| IF false-positive rate goes up (many unconfirmed `isolation_forest high`) | IF | Retrain the IF on a new baseline |
| LSTM misses known beaconing | LSTM | Adjust the threshold or retrain |
| A new attack type the RF does not classify | RF | Add the class and retrain |
| Major change in network topology | IF + LSTM | Retrain both on a new baseline |
| A new critical CVE pattern | Rules | Add a regex; no retraining |
| Sustained F1 degradation in replay | RF | Check the feature distribution |

### 11.1 Retrain the Random Forest

```bash
# Option A: 76 features. train_rf.py always writes rf_model.joblib inside
# --output-dir, so use a separate directory to avoid overwriting the active model
python scripts/train_rf.py --data-dir /path/to/CIC-UNSW-NB15 --output-dir models_new

# Option B: 86 features with payload
python scripts/retrain_with_payload.py \
    --dataset combined_with_payload.csv \
    --output models/rf_model_v2.joblib \
    --n-estimators 200 \
    --test-size 0.2

# Validate the new model before replacing the existing one
python scripts/pcap_replay.py test_attacks.pcap --attacks attacks.csv --report report.md   # the model is taken from models/ (see wiki/Evaluation.md)

# If validation is satisfactory, activate it:
# In .env: RF_MODEL_FILE=rf_model_v2.joblib   (name relative to MODELS_DIR, models/ by default)
# Restart CNDS
```

The supervised engine's loading order is: the FT-Transformer if its checkpoint is available; otherwise the Random Forest from MLflow (`cnds-supervised`, stage Production), then `RF_MODEL_FILE` and finally `rf_lite_model.joblib`. A new local file has no effect while an earlier source in that list exists.

### 11.2 Retrain the Isolation Forest

Recommended when the network changes significantly (new server, cloud migration, etc.):

```bash
# 1. Capture a new baseline (no attacks, for at least 60 minutes)
sudo tcpdump -i eth0 -w new_baseline.pcap -G 3600 -W 1

# 2. Extract features and train
python -c "
# [Extract X_host_features from the new baseline]
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from joblib import dump

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X_host_features)

model = IsolationForest(n_estimators=100, contamination=0.01, random_state=42)
model.fit(X_scaled)

dump(model,  'models/isolation_forest_v2.joblib')
dump(scaler, 'models/if_scaler_v2.joblib')
"

# 3. Activate in .env:
# IF_MODEL_FILE=isolation_forest_v2.joblib
# IF_SCALER_FILE=if_scaler_v2.joblib
```

### 11.3 Retrain the LSTM Autoencoder

The LSTM is the model most sensitive to network changes. If the network changes (working hours, new applications), the threshold can drift.

**Option 1: only readjust the threshold (no retraining)**

```python
# If the model is fine but there are many FPs or FNs, adjust the threshold in the config
import json

with open('models/lstm_config.json') as f:
    config = json.load(f)

# score = min(error / reconstruction_threshold, 1.0)
# Higher threshold → lower scores, fewer FPs (more permissive)
# Lower threshold → higher scores, fewer FNs (more aggressive)
config['reconstruction_threshold'] = 3.5  # adjust from what you observe

with open('models/lstm_config.json', 'w') as f:
    json.dump(config, f, indent=2)
# Restart CNDS to apply it
```

**Option 2: full retraining**

```bash
# Follow the procedure of step 10.3 with a new baseline
# The threshold is recomputed automatically as the 99th percentile
# Replace lstm_autoencoder.pt and lstm_config.json
```

### 11.4 Versioning with MLflow (recommended process for production)

```bash
# After training a new model:
python -c "
from src.mlflow_registry import log_model

# Load the new model
from joblib import load
new_model = load('models/rf_model_v2.joblib')

# Register it
uri = log_model(
    model         = new_model,
    artifact_path = 'rf_model_v2',
    model_name    = 'supervised',
    metrics       = {'f1_weighted': ..., 'test_samples': ...}   # values from your training run
)
print('Registered:', uri)
"

# In the MLflow UI: move it None → Staging → (validate) → Production
# CNDS loads the new Production version automatically on restart
```

---

## 12. Model evaluation

**File:** `scripts/pcap_replay.py`

### Available metrics

`EvalResult` keeps one prediction per flow (`true_label`, `is_anomaly`, `ensemble_score`, ...) and derives the counters and metrics from them:

```python
@dataclass
class EvalResult:
    predictions: List[dict]

    # tp / fp / tn / fn: properties computed over predictions
    # (attack = true_label other than BENIGN; hit = is_anomaly)

    @property
    def precision(self):  return self.tp / max(self.tp + self.fp, 1)
    @property
    def recall(self):     return self.tp / max(self.tp + self.fn, 1)
    @property
    def f1(self):
        p, r = self.precision, self.recall
        return 2 * p * r / max(p + r, 1e-9)
    @property
    def accuracy(self):
        total = self.tp + self.tn + self.fp + self.fn
        return (self.tp + self.tn) / max(total, 1)
```

### Evaluation with a labelled PCAP

```bash
# Replay a known PCAP and compare against the ground truth
python scripts/pcap_replay.py test_attacks.pcap \
    --output results.json --report report.md \
    --labels labels.csv          # src_ip,dst_ip,src_port,dst_port,protocol,label
# or --attacks attacks.csv (label,src_ip,dst_ip,dst_port,start,end); see wiki/Evaluation.md
```

### Evaluation with the digital twin

```bash
cd demo
python run_demo.py            # options: --no-generate, --scenario NAME
```

The output is terminal-only (there is no JSON option): the alerts of each scenario, a summary table with the number of alerts per scenario, the breakdown by severity and the MITRE techniques seen.

### Recommended minimum performance benchmark

| Scenario | Minimum detection rate | Maximum FP rate |
|---|---|---|
| ICMP flood | 99% | < 1% |
| SYN flood/scan on one flow (>20 SYNs, `PORT_SCAN_THRESHOLD`) | 95% | < 2% |
| Port sweep across many ports (`port_scan`, `HOST_SCAN_PORTS`) | 95% | < 2% |
| SSH/FTP brute force (`brute_force`) | 85% | < 5% |
| Web SQLi/XSS | 90% | < 3% |
| Data exfiltration (slow) | 70% | < 5% |
| Normal traffic | — | < 2% |

These values are recommended targets, not measured results. If a newly trained model does not reach them in `pcap_replay.py`, it should not be promoted to production. The host-level `port_scan` (#87) and `brute_force` (#88) rules cover the port sweep and the brute-force rows; they count connection starts, not failed logins. On real traffic, the cnds-red-team `killchain-01` campaign against raspi-189 (2026-11-29) was caught by `port_scan`, `brute_force`, the five `payload:*` rules it sent, `dns_burst` and `syn_scan`. See [use-cases.md](use-cases.md).

---

## 13. Hyperparameter reference

Every parameter configurable through `.env`, with its default and its effect:

### FT-Transformer parameters

| Variable | Default | Range | Description |
|---|---|---|---|
| `FT_TEMPERATURE` | 2.0 | [0.1, 10.0] | Temperature scaling of the logits before the softmax. T > 1 reduces over-confidence; T = 1.0 disables it. |
| `FT_USE_GPU` | false | — | CUDA inference with bfloat16 autocast when `true` |
| `FT_NPU_URL` | _(empty)_ | `http(s)://...` | URL of the HTTP NPU offload server (`/health`, `/v1/cnds/predict`); automatic fallback to local PyTorch if the probe fails |

**Note on Python dependencies:** `scikit-learn` is pinned to `>=1.6.1,<2.0` to protect the compatibility of the `StandardScaler` serialised in `unified_scaler.pkl`. An upgrade to scikit-learn 2.0+ can invalidate the existing scaler — if the dependency is upgraded, regenerate the scaler from the same training set.

---

### Ensemble parameters

| Variable | Default | Range | Effect of raising it |
|---|---|---|---|
| `WEIGHT_SUPERVISED` | 0.30 | [0, 1] | More weight to the supervised engine (FT-T or RF fallback) |
| `WEIGHT_IFOREST` | 0.20 | [0, 1] | More sensitive to volumetric anomalies |
| `WEIGHT_LSTM` | 0.10 | [0, 1] | More sensitive to temporal behaviour; at 0 the engine is not run |
| `WEIGHT_RULES` | 0.25 | [0, 1] | More sensitive to threshold patterns |
| `WEIGHT_BASELINE` | 0.15 | [0, 1] | Weight of the baseline engine (live unsupervised pipeline) |
| `ENSEMBLE_THRESHOLD` | 0.55 | [0, 1] | Lower → more FPs, more detection; higher → fewer FPs, more FNs |
| `CALIBRATION_TEMPERATURE` | 1.0 | (0, 10] | Lower → sharper scores; higher → softer scores (ensemble) |

### Random Forest parameters

They are not environment variables: they are set at training time.

| Parameter | Default | Description |
|---|---|---|
| `n_estimators` | 200 (`train_rf.py --estimators`), 100 (`retrain_with_payload.py --n-estimators`) | Trees |
| `max_depth` | 20 (`train_rf.py --max-depth`); unlimited in `retrain_with_payload.py` | Maximum depth |
| `random_state` | 42 | Reproducibility seed |
| `test_size` | 0.2 | Test fraction (`--test-size`) |

### Isolation Forest parameters

| Parameter | Value | Description |
|---|---|---|
| `contamination` | 0.01 | Value used by the live baseline pipeline (`window_trainer.py`, 200 trees) and by the example in section 10.2 |
| Sigmoid steepness | 5.0 | Hardcoded in `isolation_forest.py:score()` |

`IF_CONTAMINATION` (0.05), `IF_N_ESTIMATORS` (200), `IF_MIN_SAMPLES` and `IF_TRAINING_STATUS_FILE` are defined in `src/config.py`, but no runtime code reads them.

### LSTM parameters

| Key in lstm_config.json | Current value | Description |
|---|---|---|
| `sequence_length` | 20 | Time steps per sequence |
| `hidden_dim` | 64 | LSTM hidden state size |
| `latent_dim` | 32 | Latent representation size |
| `num_layers` | 2 | Stacked LSTM layers |
| `dropout` | 0.2 | Dropout between LSTM layers |
| `n_features` | 18 | Host features per step |
| `reconstruction_threshold` | 2.973 | Reconstruction error (MSE) normalised to score 1.0; 0.1 if the key is missing |

### Extraction parameters

| Variable | Default | Effect |
|---|---|---|
| `FLOW_TIMEOUT` | 120s | Longer → more complete features; more memory |
| `ACTIVE_IDLE_THRESH` | 1.0s | Gap that separates active/idle periods |
| `MIN_PACKETS_FOR_ML` | 10 | No effect: defined in `src/config.py`, no runtime code reads it |
| `HOST_WINDOW_SIZE` | 100 | Larger → more stable statistics |
| `MAX_TRACKED_IPS` | 5,000 | Larger → more state in memory |
| `MAX_ACTIVE_FLOWS` | 50,000 | Concurrent flow limit |

### Rule thresholds

| Variable | Default | Notes |
|---|---|---|
| `ICMP_FLOOD_THRESHOLD` | 50 | `icmp_flood`: forward packets of an ICMP flow above this value |
| `PORT_SCAN_THRESHOLD` | 20 | `syn_scan`: SYNs in one flow above this value and fewer than 5 forward packets carrying data |
| `HOST_SCAN_PORTS` / `HOST_SCAN_WINDOW_SECS` | 15 / 60 | `port_scan`: distinct destination ports of one target from one source within the window; 0 disables it |
| `HOST_BRUTE_CONNS` / `HOST_BRUTE_WINDOW_SECS` | 15 / 60 | `brute_force`: distinct TCP connections to one watched port (`HOST_BRUTE_PORTS`, default `21,22,23,445,3389,5900`) within the window; 0 disables it |
| `HOST_DNS_QNAMES` / `HOST_DNS_WINDOW_SECS` | 40 / 10 | `dns_burst`: distinct names under one parent domain asked to one resolver within the window; 0 disables it |
| `LARGE_PAYLOAD_BYTES` | 10,000 | `large_payload`: size of the flow's largest forward packet |
| Asymmetric ratio | 50 | Hardcoded in `rules.py`: forward bytes / backward bytes, with more than 10 forward packets and at least one backward |

### Adaptive-weights parameters

| Variable | Default | Description |
|---|---|---|
| `ADAPTIVE_WEIGHTS_ENABLED` | `false` | Enable the adaptation mechanism |
| `ADAPTIVE_MIN_SAMPLES` | 100 | Minimum labelled alerts |
