"""Configuration for the Cognitive Network Defense System (CNDS)."""

import json as _json
import os
import sys
import logging

_logger = logging.getLogger(__name__)


class ConfigurationError(Exception):
    """Raised when configuration validation fails."""
    pass


def _validate_config():
    """Validate configuration on module load. Raises ConfigurationError on failure."""
    errors = []

    # All five engine weights must sum to 1.0. WEIGHT_BASELINE is included because
    # the ensemble normalises over *active* engines — omitting baseline from the
    # budget would silently compress all other weights when it activates.
    weight_sum = WEIGHT_SUPERVISED + WEIGHT_IFOREST + WEIGHT_LSTM + WEIGHT_RULES + WEIGHT_BASELINE
    if not (0.99 <= weight_sum <= 1.01):
        errors.append(
            f"Engine weights (supervised+iforest+lstm+rules+baseline) must sum to 1.0, "
            f"got {weight_sum:.3f}"
        )

    # Validate thresholds are in valid ranges
    if not (0.0 <= ENSEMBLE_THRESHOLD <= 1.0):
        errors.append(f"ENSEMBLE_THRESHOLD must be in [0,1], got {ENSEMBLE_THRESHOLD}")

    if not (0.0 < CALIBRATION_TEMPERATURE <= 10.0):
        errors.append(f"CALIBRATION_TEMPERATURE must be in (0,10], got {CALIBRATION_TEMPERATURE}")

    if not (0.1 <= FT_TEMPERATURE <= 10.0):
        errors.append(f"FT_TEMPERATURE must be in [0.1, 10.0], got {FT_TEMPERATURE}")

    if FT_NPU_URL and not FT_NPU_URL.startswith(("http://", "https://")):
        errors.append(
            f"FT_NPU_URL must start with http:// or https://, got {FT_NPU_URL!r}"
        )

    if FLOW_TIMEOUT <= 0:
        errors.append(f"FLOW_TIMEOUT must be positive, got {FLOW_TIMEOUT}")

    if PACKET_WORKERS < 1:
        errors.append(f"PACKET_WORKERS must be >= 1, got {PACKET_WORKERS}")

    if GUARDIAN_POLL_INTERVAL_SECS <= 0:
        errors.append(f"GUARDIAN_POLL_INTERVAL_SECS must be positive, got {GUARDIAN_POLL_INTERVAL_SECS}")

    if GUARDIAN_BLOCK_MINUTES <= 0:
        errors.append(f"GUARDIAN_BLOCK_MINUTES must be positive, got {GUARDIAN_BLOCK_MINUTES}")

    if GUARDIAN_MIN_SEVERITY not in ("low", "medium", "high", "critical"):
        errors.append(
            f"GUARDIAN_MIN_SEVERITY must be one of low/medium/high/critical, got {GUARDIAN_MIN_SEVERITY!r}"
        )

    if errors:
        msg = "Configuration validation failed:\n  - " + "\n  - ".join(errors)
        raise ConfigurationError(msg)


# ── Capture ─────────────────────────────────────────────────────────────────
CAPTURE_INTERFACE = os.getenv("CAPTURE_INTERFACE", None)   # None = auto
PACKET_WORKERS    = int(os.getenv("PACKET_WORKERS", "4"))
PACKET_QUEUE_SIZE = int(os.getenv("PACKET_QUEUE_SIZE", "20000"))

# ── Flow extractor ──────────────────────────────────────────────────────────
FLOW_TIMEOUT        = float(os.getenv("FLOW_TIMEOUT", "120"))    # seconds
MAX_ACTIVE_FLOWS    = int(os.getenv("MAX_ACTIVE_FLOWS", "50000"))
ACTIVE_IDLE_THRESH  = float(os.getenv("ACTIVE_IDLE_THRESH", "1.0"))  # seconds
MAX_PAYLOAD_SAMPLES = int(os.getenv("MAX_PAYLOAD_SAMPLES", "50"))    # per flow
PAYLOAD_SAMPLE_BYTES = int(os.getenv("PAYLOAD_SAMPLE_BYTES", "4096")) # per packet

# ── Host extractor ───────────────────────────────────────────────────────────
HOST_WINDOW_SIZE    = int(os.getenv("HOST_WINDOW_SIZE", "100"))   # packet history
MAX_TRACKED_IPS     = int(os.getenv("MAX_TRACKED_IPS", "5000"))
MIN_PACKETS_FOR_ML  = int(os.getenv("MIN_PACKETS_FOR_ML", "10"))

COMMON_PORTS = {
    20, 21, 22, 23, 25, 53, 80, 110, 143, 443,
    465, 587, 993, 995, 3306, 5432, 6379, 8080, 8443,
}

# ── Engine weights ────────────────────────────────────────────────────────────
# rules was 0.05 (redistributed to ~0.06 whenever baseline is unavailable) —
# too low for a deterministic signature match to ever be felt: even a
# certain (score=1.0) sql_injection/log4j hit couldn't clear ENSEMBLE_THRESHOLD
# on its own. Raised to 0.25 so signature evidence carries real weight in the
# blend; CRITICAL_RULES below additionally guarantees an alert regardless of
# the blend for the small set of unambiguous attack patterns.
WEIGHT_SUPERVISED   = float(os.getenv("WEIGHT_SUPERVISED", "0.30"))
WEIGHT_IFOREST      = float(os.getenv("WEIGHT_IFOREST",   "0.20"))
WEIGHT_LSTM         = float(os.getenv("WEIGHT_LSTM",      "0.10"))
WEIGHT_RULES        = float(os.getenv("WEIGHT_RULES",     "0.25"))
WEIGHT_BASELINE     = float(os.getenv("WEIGHT_BASELINE",  "0.15"))
ENSEMBLE_THRESHOLD  = float(os.getenv("ENSEMBLE_THRESHOLD", "0.55"))

# Rule names that are unambiguous signature matches for a known attack pattern
# (not statistical hints) — any one of these forces is_anomaly=True and a
# critical severity score, independent of how the weighted engines vote.
# syn_scan added 2026-10-21: >20 SYNs on one flow with no completing
# handshake (rules.py's syn_flag_cnt/fwd_act_data_pkts check) is as
# unambiguous a signature as the payload matches below — a real flood/scan
# confirmed live against raspi-189 (cnds-red-team's syn_flood scenario) never
# surfaced an alert without this, because WEIGHT_RULES alone (0.05-0.25
# depending on deployment) can't clear ENSEMBLE_THRESHOLD on its own.
CRITICAL_RULES = set(
    x.strip() for x in os.getenv(
        "CRITICAL_RULES",
        "payload:sql_injection,payload:command_injection,payload:log4j,"
        "payload:shellshock,payload:xss,payload:path_traversal,malicious_ja3,"
        "syn_scan,port_scan,brute_force,dns_burst",
    ).split(",") if x.strip()
)

# ── Per-attack-type weight overrides (Phase 4) ───────────────────────────────
# JSON string mapping attack type → {engine: weight}
# Example: '{"DoS": {"supervised": 0.6, "rules": 0.2}, "PortScan": {"rules": 0.5}}'
ATTACK_TYPE_WEIGHTS = _json.loads(os.getenv("ATTACK_TYPE_WEIGHTS", "{}"))

# Confidence calibration: Platt scaling temperature (>1 = softer, <1 = sharper)
CALIBRATION_TEMPERATURE = float(os.getenv("CALIBRATION_TEMPERATURE", "1.0"))

# ── Rule thresholds ───────────────────────────────────────────────────────────
RATE_SPIKE_MULTIPLIER = float(os.getenv("RATE_SPIKE_MULTIPLIER", "2.0"))
ICMP_FLOOD_THRESHOLD  = int(os.getenv("ICMP_FLOOD_THRESHOLD", "50"))
PORT_SCAN_THRESHOLD   = int(os.getenv("PORT_SCAN_THRESHOLD", "20"))   # unique ports
LARGE_PAYLOAD_BYTES   = int(os.getenv("LARGE_PAYLOAD_BYTES", "10000"))
ALERT_COOLDOWN_SECS   = int(os.getenv("ALERT_COOLDOWN_SECS", "60"))
# Host-level port scan (src/features/scan_tracker.py): one source starting TCP connections to
# at least HOST_SCAN_PORTS distinct ports of one target within HOST_SCAN_WINDOW_SECS.
# 0 disables the rule. HOST_SCAN_ALLOWLIST: comma-separated source IPs that are never flagged
# (monitoring probes, vulnerability scanners you run yourself).
HOST_SCAN_PORTS       = int(os.getenv("HOST_SCAN_PORTS", "15"))
HOST_SCAN_WINDOW_SECS = float(os.getenv("HOST_SCAN_WINDOW_SECS", "60"))
HOST_SCAN_ALLOWLIST   = [x.strip() for x in os.getenv("HOST_SCAN_ALLOWLIST", "").split(",") if x.strip()]
# Host-level brute force (same module): one source starting at least HOST_BRUTE_CONNS distinct
# TCP connections (distinct source ports) to one service port within HOST_BRUTE_WINDOW_SECS.
# Only the ports in HOST_BRUTE_PORTS are watched (a browser opens many connections to 443).
# 0 disables the rule. HOST_BRUTE_ALLOWLIST: source IPs never flagged (Ansible, backup jobs).
HOST_BRUTE_CONNS       = int(os.getenv("HOST_BRUTE_CONNS", "15"))
HOST_BRUTE_WINDOW_SECS = float(os.getenv("HOST_BRUTE_WINDOW_SECS", "60"))
HOST_BRUTE_PORTS       = [int(x) for x in os.getenv("HOST_BRUTE_PORTS", "21,22,23,445,3389,5900").split(",") if x.strip()]
HOST_BRUTE_ALLOWLIST   = [x.strip() for x in os.getenv("HOST_BRUTE_ALLOWLIST", "").split(",") if x.strip()]
# Host-level DNS burst (same module): one source asking one resolver for at least HOST_DNS_QNAMES
# distinct names under one parent domain (last two labels) within HOST_DNS_WINDOW_SECS.
# Calibrated on 47.9 days of AdGuard query log (31 LAN clients, 1.35 M queries): the benign
# maximum was 27 per 10 s; the smallest red-team tunneling burst was 56. 0 disables the rule.
# HOST_DNS_ALLOWLIST: source IPs never flagged (a forwarding resolver, a crawler).
HOST_DNS_QNAMES       = int(os.getenv("HOST_DNS_QNAMES", "40"))
HOST_DNS_WINDOW_SECS  = float(os.getenv("HOST_DNS_WINDOW_SECS", "10"))
HOST_DNS_ALLOWLIST    = [x.strip() for x in os.getenv("HOST_DNS_ALLOWLIST", "").split(",") if x.strip()]

# ── Model paths ────────────────────────────────────────────────────────────────
MODELS_DIR          = os.getenv("MODELS_DIR", "models")
RF_MODEL_PATH       = os.path.join(MODELS_DIR, os.getenv("RF_MODEL_FILE", "rf_model.joblib"))
RF_LITE_MODEL_PATH  = os.path.join(MODELS_DIR, os.getenv("RF_LITE_MODEL_FILE", "rf_lite_model.joblib"))
IF_MODEL_PATH       = os.path.join(MODELS_DIR, os.getenv("IF_MODEL_FILE", "isolation_forest.joblib"))
IF_SCALER_PATH      = os.path.join(MODELS_DIR, os.getenv("IF_SCALER_FILE", "if_scaler.joblib"))
LSTM_MODEL_PATH     = os.path.join(MODELS_DIR, os.getenv("LSTM_MODEL_FILE", "lstm_autoencoder.pt"))
LSTM_CONFIG_PATH    = os.path.join(MODELS_DIR, os.getenv("LSTM_CONFIG_FILE", "lstm_config.json"))
# Integrity check for pickle artifacts (see src/model_integrity.py): auto | enforce | off
MODEL_INTEGRITY_MODE = os.getenv("MODEL_INTEGRITY_MODE", "auto").lower()
MODEL_MANIFEST_PATH  = os.getenv("MODEL_MANIFEST_PATH", os.path.join(MODELS_DIR, "MANIFEST.sha256"))

# ── Unified FT-Transformer (supersedes RF when present) ──────────────────────
FT_MODEL_PATH       = os.path.join(
    MODELS_DIR, os.getenv("FT_MODEL_FILE", "unified/unified_ft_transformer.pt")
)
FT_SCALER_PATH      = os.path.join(
    MODELS_DIR, os.getenv("FT_SCALER_FILE", "unified/unified_scaler.pkl")
)
FT_USE_GPU          = os.getenv("FT_USE_GPU", "false").lower() == "true"
# Optional HTTP NPU offload server (e.g. http://<host>:8090 exposing /health and
# /v1/cnds/predict). When reachable, inference runs remotely without requiring
# local torch; falls back to MLflow/local checkpoint if unreachable.
FT_NPU_URL          = os.getenv("FT_NPU_URL", "").strip()
# Temperature scaling applied to logits before softmax (T > 1 reduces over-confidence).
# Transformer classifiers are typically over-confident out of the box; T=2.0 is the
# empirically motivated default. Set to 1.0 to disable.
FT_TEMPERATURE      = float(os.getenv("FT_TEMPERATURE", "2.0"))
# Hopfield novelty (SHE energy over the FT-Transformer CLS embedding). Shadow mode only:
# logged as `novelty=` on alerts and as [NOVELTY-SHADOW] lines, never weighted in the
# ensemble. Inert when the prototype file is missing or was fitted on another model.
# Fit it with scripts/fit_hopfield_prototypes.py.
HOPFIELD_NOVELTY_ENABLED = os.getenv("HOPFIELD_NOVELTY_ENABLED", "true").lower() == "true"
HOPFIELD_PROTOTYPES_PATH = os.path.join(
    MODELS_DIR, os.getenv("HOPFIELD_PROTOTYPES_FILE", "unified/she_prototypes.npz")
)
MLFLOW_FT_REGISTRY_NAME = os.getenv("MLFLOW_FT_REGISTRY_NAME", "ml-ids-unified-ft-transformer")
MLFLOW_FT_STAGE     = os.getenv("MLFLOW_FT_STAGE", "None")  # MLflow default stage if none set

# ── Isolation Forest training ─────────────────────────────────────────────────
IF_TRAINING_STATUS_FILE = os.getenv("IF_TRAINING_STATUS_FILE", "/tmp/cnds_if_training_status.json")
IF_CONTAMINATION        = float(os.getenv("IF_CONTAMINATION", "0.05"))
IF_N_ESTIMATORS         = int(os.getenv("IF_N_ESTIMATORS", "200"))
IF_MIN_SAMPLES          = int(os.getenv("IF_MIN_SAMPLES", "100"))

# ── MLflow (Phase 5) ──────────────────────────────────────────────────────────
MLFLOW_TRACKING_URI = os.getenv("MLFLOW_TRACKING_URI", "")  # set to your MLflow server URL
MLFLOW_REGISTRY_NAME = os.getenv("MLFLOW_REGISTRY_NAME", "cnds")

# ── Database ────────────────────────────────────────────────────────────────────
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./cnds.db")

# ── API ────────────────────────────────────────────────────────────────────────
API_HOST = os.getenv("API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("API_PORT", "8000"))
API_KEY  = os.getenv("API_KEY", "")   # empty requires JWT_SECRET or AUTH_DISABLED=true
# Explicit opt-out: only the literal "true" (any case) lets the API start with
# no API_KEY/JWT_SECRET. Anything else fails closed. Lab/local use only.
AUTH_DISABLED = os.getenv("AUTH_DISABLED", "false").strip().lower() == "true"
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]

# ── JWT Auth (Phase 7) ────────────────────────────────────────────────────────
JWT_SECRET    = os.getenv("JWT_SECRET", "")       # empty = JWT off (then API_KEY or AUTH_DISABLED=true required)
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

# ── Observability (Phase 7) ───────────────────────────────────────────────────
PROMETHEUS_ENABLED = os.getenv("PROMETHEUS_ENABLED", "false").lower() == "true"
# When set, GET /metrics requires "Authorization: Bearer <token>" (Prometheus: `authorization.credentials`).
# Empty = /metrics is public, as before.
METRICS_TOKEN = os.getenv("METRICS_TOKEN", "")
OTEL_EXPORTER_ENDPOINT = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

# ── Alerts ─────────────────────────────────────────────────────────────────────
DEDUP_WINDOW_SECS = int(os.getenv("DEDUP_WINDOW_SECS", "300"))

# ── GeoIP (Phase 8) ───────────────────────────────────────────────────────────
GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH", "")  # path to GeoLite2-City.mmdb; empty = disabled

# ── Alert correlation (Phase 8) ───────────────────────────────────────────────
CORRELATION_WINDOW_SECS = int(os.getenv("CORRELATION_WINDOW_SECS", "300"))
CORRELATION_THRESHOLD   = int(os.getenv("CORRELATION_THRESHOLD", "5"))  # alerts before auto-incident

# ── Adaptive weights (Phase 8) ────────────────────────────────────────────────
ADAPTIVE_WEIGHTS_ENABLED = os.getenv("ADAPTIVE_WEIGHTS_ENABLED", "false").lower() == "true"
ADAPTIVE_MIN_SAMPLES     = int(os.getenv("ADAPTIVE_MIN_SAMPLES", "100"))
# Labeled (tp+fp) alerts after which GET /api/feedback-stats reports retrain_ready (cnds#7)
# Asset inventory (host_profiles): enable flag and how often in-memory counters are merged into the DB
ASSET_INVENTORY_ENABLED = os.getenv("ASSET_INVENTORY_ENABLED", "true").lower() == "true"
ASSET_FLUSH_SECS        = int(os.getenv("ASSET_FLUSH_SECS", "60"))
FEEDBACK_RETRAIN_THRESHOLD = int(os.getenv("FEEDBACK_RETRAIN_THRESHOLD", "500"))

# ── logwatch: attack detection from service logs (cnds#53-#59) ───────────────
# Empty LOKI_URL disables it. Streams map a service name (it picks the parser) to a LogQL selector.
LOKI_URL            = os.getenv("LOKI_URL", "").rstrip("/")
LOKI_USER           = os.getenv("LOKI_USER", "")
LOKI_PASSWORD       = os.getenv("LOKI_PASSWORD", "")
LOGWATCH_STREAMS    = _json.loads(os.getenv("LOGWATCH_STREAMS", '{"gitea": "{container=\\"gitea\\"}"}'))
LOGWATCH_POLL_SECS  = int(os.getenv("LOGWATCH_POLL_SECS", "60"))
LOGWATCH_BATCH      = int(os.getenv("LOGWATCH_BATCH", "1000"))            # entries per Loki request
LOGWATCH_BACKFILL_SECS = int(os.getenv("LOGWATCH_BACKFILL_SECS", "86400"))  # history read on first start (primes the 24 h windows)
LOGWATCH_LAG_SECS   = int(os.getenv("LOGWATCH_LAG_SECS", "15"))           # ignore the newest seconds: log shippers deliver late
LOGWATCH_SILENT_POLLS = int(os.getenv("LOGWATCH_SILENT_POLLS", "30"))     # polls with no entries before a "source silent" alert
LOGWATCH_QUIET_HOURS = _json.loads(os.getenv("LOGWATCH_QUIET_HOURS", "{}"))  # {"gitea": "23:00-07:00"}: expected downtime, no "source silent" alert
LOGWATCH_QUIET_TZ   = os.getenv("LOGWATCH_QUIET_TZ", "UTC")              # time zone of LOGWATCH_QUIET_HOURS, e.g. Europe/Madrid
LOGWATCH_RULES_DIR  = os.getenv("LOGWATCH_RULES_DIR", "")                 # empty = the rules shipped in src/logwatch/rules
# Sources the "untrusted" rules ignore: private ranges, Docker, Tailscale, loopback. Add your own public IPs.
LOGWATCH_TRUSTED_CIDRS = [c.strip() for c in os.getenv(
    "LOGWATCH_TRUSTED_CIDRS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,127.0.0.0/8").split(",") if c.strip()]

# ── Notifications (Phase 8) ───────────────────────────────────────────────────
WEBHOOK_URLS       = [u.strip() for u in os.getenv("WEBHOOK_URLS", "").split(",") if u.strip()]
NOTIFY_MIN_SEVERITY = os.getenv("NOTIFY_MIN_SEVERITY", "high")  # minimum severity to notify
# ntfy (https://ntfy.sh): push notifications to phones. Empty NTFY_URL = disabled.
NTFY_URL       = os.getenv("NTFY_URL", "").rstrip("/")       # e.g. http://192.168.1.189:2586
NTFY_TOPIC     = os.getenv("NTFY_TOPIC", "cnds")
NTFY_USER      = os.getenv("NTFY_USER", "")                  # basic auth (write-only user is enough)
NTFY_PASSWORD  = os.getenv("NTFY_PASSWORD", "")
NTFY_TOKEN     = os.getenv("NTFY_TOKEN", "")                 # access token; wins over user/password
DASHBOARD_URL  = os.getenv("DASHBOARD_URL", "").rstrip("/")  # e.g. http://192.168.1.38:8511; adds a tap-to-open link
TELEGRAM_BOT_TOKEN  = os.getenv("TELEGRAM_BOT_TOKEN", "")       # empty = disabled
TELEGRAM_CHAT_ID    = os.getenv("TELEGRAM_CHAT_ID", "")
# Comma-separated Telegram user IDs allowed to press Confirm/Undo. Empty = only TELEGRAM_CHAT_ID
# itself when that is a private chat (positive ID); a group chat needs this set explicitly.
TELEGRAM_ALLOWED_USER_IDS = set(filter(None, (
    s.strip() for s in os.getenv("TELEGRAM_ALLOWED_USER_IDS", "").split(",")
)))

# ── Triage agent (MCP roadmap phase 2) ────────────────────────────────────────
# An out-of-process consumer (python -m src.triage) that annotates alerts with
# an advisory verdict. It never acknowledges, blocks or unblocks anything.
TRIAGE_MODE              = os.getenv("TRIAGE_MODE", "workflow")    # workflow | agent
TRIAGE_MIN_SEVERITY      = os.getenv("TRIAGE_MIN_SEVERITY", "high")
TRIAGE_LOOKBACK_HOURS    = int(os.getenv("TRIAGE_LOOKBACK_HOURS", "24"))
TRIAGE_BATCH_SIZE        = int(os.getenv("TRIAGE_BATCH_SIZE", "10"))
TRIAGE_MIN_CONFIDENCE    = float(os.getenv("TRIAGE_MIN_CONFIDENCE", "0.6"))
TRIAGE_DAILY_BUDGET_USD  = float(os.getenv("TRIAGE_DAILY_BUDGET_USD", "2.0"))
TRIAGE_MAX_USD_PER_ALERT = float(os.getenv("TRIAGE_MAX_USD_PER_ALERT", "0.25"))
TRIAGE_MAX_TURNS         = int(os.getenv("TRIAGE_MAX_TURNS", "8"))
TRIAGE_TIMEOUT_SECS      = int(os.getenv("TRIAGE_TIMEOUT_SECS", "180"))
TRIAGE_POLL_INTERVAL_SECS = int(os.getenv("TRIAGE_POLL_INTERVAL_SECS", "300"))
TRIAGE_CLAUDE_BIN        = os.getenv("TRIAGE_CLAUDE_BIN", "claude")
TRIAGE_CLAUDE_MODEL      = os.getenv("TRIAGE_CLAUDE_MODEL", "")   # empty = CLI default
# --bare skips the host's hooks/CLAUDE.md/MCP and requires ANTHROPIC_API_KEY.
TRIAGE_CLAUDE_BARE       = os.getenv("TRIAGE_CLAUDE_BARE", "true").lower() == "true"
# Agent mode only: MCP config JSON that registers the read-only cnds server.
TRIAGE_MCP_CONFIG        = os.getenv("TRIAGE_MCP_CONFIG", "")
# Which model answers: "claude" (claude -p, above) or "ollama" (local model, workflow mode only).
TRIAGE_BACKEND           = os.getenv("TRIAGE_BACKEND", "claude").strip().lower()
TRIAGE_OLLAMA_URL        = os.getenv("TRIAGE_OLLAMA_URL", "http://127.0.0.1:11434")
TRIAGE_OLLAMA_MODEL      = os.getenv("TRIAGE_OLLAMA_MODEL", "gemma4:12b")
# Ollama "think" field: false (default; gemma4/qwen3 otherwise spend thousands of tokens
# thinking), true, or empty to omit it (models without thinking reject the field).
_think = os.getenv("TRIAGE_OLLAMA_THINK", "false").strip().lower()
TRIAGE_OLLAMA_THINK      = None if _think == "" else _think == "true"

# ── Rate limiting (Phase 8) ───────────────────────────────────────────────────
RATE_LIMIT_REQUESTS = int(os.getenv("RATE_LIMIT_REQUESTS", "60"))   # per window
RATE_LIMIT_WINDOW   = int(os.getenv("RATE_LIMIT_WINDOW", "60"))     # seconds

# ── DNS logging (Phase 8) ─────────────────────────────────────────────────────
DNS_LOGGING_ENABLED = os.getenv("DNS_LOGGING_ENABLED", "false").lower() == "true"

# ── Confidence decay (Phase 9) ────────────────────────────────────────────────
CONFIDENCE_DECAY_FACTOR = float(os.getenv("CONFIDENCE_DECAY_FACTOR", "0.9"))  # per repeat alert
CONFIDENCE_DECAY_WINDOW = int(os.getenv("CONFIDENCE_DECAY_WINDOW", "300"))    # seconds

# ── IP allowlist / blocklist (Phase 9) ────────────────────────────────────────
# Supports individual IPs and CIDR ranges (e.g. 10.0.0.1,192.168.0.0/16)
IP_ALLOWLIST = set(filter(None, os.getenv("IP_ALLOWLIST", "").split(",")))
IP_BLOCKLIST = set(filter(None, os.getenv("IP_BLOCKLIST", "").split(",")))

# ── Device profiles — trusted outbound domains per device IP ──────────────────
# JSON mapping: {"<src_ip>": ["domain.suffix", ...]}
# Flows from a listed src_ip whose dst resolves to one of its trusted suffixes
# are skipped before the detection pipeline runs.
# Example: {"192.168.1.x": ["synology.com", "quickconnect.to", "synology.cn"]}
TRUSTED_OUTBOUND: dict = _json.loads(os.getenv("TRUSTED_OUTBOUND", "{}"))

# ── Logging ────────────────────────────────────────────────────────────────────
LOG_FORMAT = os.getenv("LOG_FORMAT", "text")  # "text" or "json"

# ── JA3 TLS fingerprinting ────────────────────────────────────────────────────
JA3_ENABLED = os.getenv("JA3_ENABLED", "true").lower() == "true"
MALICIOUS_JA3_FILE = os.getenv("MALICIOUS_JA3_FILE", "")

# ── Threat Intelligence Feeds ──────────────────────────────────────────────────
ABUSEIPDB_URL = os.getenv("ABUSEIPDB_URL", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
MALICIOUS_JA3_URL = os.getenv("MALICIOUS_JA3_URL", "")
MISP_URL = os.getenv("MISP_URL", "")
MISP_API_KEY = os.getenv("MISP_API_KEY", "")
THREAT_INTEL_REFRESH_MINUTES = int(os.getenv("THREAT_INTEL_REFRESH_MINUTES", "60"))

# ── Unsupervised baseline ─────────────────────────────────────────────────────
BASELINE_COLLECTION_ENABLED = os.getenv("BASELINE_COLLECTION_ENABLED", "true").lower() == "true"
# Composite trigger for the first/next baseline training window. Defaults suit a
# large network; a home LAN (~10 talkers) must lower the IP/vector floors or it never fires.
# Optional copy of every collected window to disk for offline evaluation (empty = off).
BASELINE_DUMP_DIR  = os.getenv("BASELINE_DUMP_DIR", "")
BASELINE_DUMP_KEEP = int(os.getenv("BASELINE_DUMP_KEEP", "48"))  # newest N files, 0 = keep all
BASELINE_MIN_VECTORS      = int(os.getenv("BASELINE_MIN_VECTORS", "50000"))
BASELINE_MIN_SRC_IPS      = int(os.getenv("BASELINE_MIN_SRC_IPS", "20"))
BASELINE_MIN_ELAPSED_SECS = float(os.getenv("BASELINE_MIN_ELAPSED_SECS", "1800"))
BASELINE_MIN_PORT_ENTROPY = float(os.getenv("BASELINE_MIN_PORT_ENTROPY", "2.5"))
# Hosts whose traffic must never train the baseline: red-team / cnds-red-team attackers,
# vulnerability scanners you run yourself. Comma-separated IPs or CIDRs; a flow is skipped
# when its source OR destination matches. Their flows are still scored and can still alert.
BASELINE_EXCLUDE_SOURCES = [
    x.strip() for x in os.getenv("BASELINE_EXCLUDE_SOURCES", "").split(",") if x.strip()
]
# Stability gate: a freshly trained window is NOT promoted when its LSTM threshold is more than
# this factor above/below the median of the last accepted ones (0 disables the gate). After
# BASELINE_MAX_CONSECUTIVE_REJECTS rejections in a row the new level is accepted as a regime change.
BASELINE_THRESHOLD_MAX_RATIO = float(os.getenv("BASELINE_THRESHOLD_MAX_RATIO", "3.0"))
BASELINE_THRESHOLD_REF_WINDOWS = int(os.getenv("BASELINE_THRESHOLD_REF_WINDOWS", "5"))
BASELINE_MAX_CONSECUTIVE_REJECTS = int(os.getenv("BASELINE_MAX_CONSECUTIVE_REJECTS", "3"))
# While the baseline engine has no model (e.g. MLflow was unreachable at startup), retry the
# load in the background at most this often, in seconds. Without it the engine stayed off until
# the next window was trained, which can take hours. 0 = only load at startup and after training.
BASELINE_LOAD_RETRY_SECS = float(os.getenv("BASELINE_LOAD_RETRY_SECS", "300"))
# Input-feature drift of the supervised model (src/monitoring/feature_drift.py)
DRIFT_ENABLED       = os.getenv("DRIFT_ENABLED", "true").lower() == "true"
DRIFT_WINDOW_FLOWS  = int(os.getenv("DRIFT_WINDOW_FLOWS", "5000"))     # flows per tumbling window
DRIFT_MIN_FLOWS     = int(os.getenv("DRIFT_MIN_FLOWS", "200"))         # flows before a partial window is reported
DRIFT_FEATURE_Z     = float(os.getenv("DRIFT_FEATURE_Z", "1.0"))       # live-vs-train mean shift (train std) that marks a feature drifted
DRIFT_WARN_FRACTION = float(os.getenv("DRIFT_WARN_FRACTION", "0.10"))  # share of drifted features -> warning
DRIFT_CRIT_FRACTION = float(os.getenv("DRIFT_CRIT_FRACTION", "0.25"))  # share of drifted features -> critical
BASELINE_DRIFT_WARN = float(os.getenv("BASELINE_DRIFT_WARN", "0.30"))  # warning threshold
BASELINE_DRIFT_CRIT = float(os.getenv("BASELINE_DRIFT_CRIT", "0.60"))  # critical threshold  # path to known-bad hashes

# ── Guardian auto-response (Phase 10) ─────────────────────────────────────────
GUARDIAN_ENABLED    = os.getenv("GUARDIAN_ENABLED", "false").lower() == "true"
GUARDIAN_MIN_SEVERITY = os.getenv("GUARDIAN_MIN_SEVERITY", "critical")
# Alert sources the Guardian may act on: "detector" (capture pipeline) and/or "api" (POST /api/predict).
# Default is detector-only so a caller of /api/predict cannot make the Guardian block a LAN host.
GUARDIAN_ALERT_SOURCES = set(filter(None, (
    s.strip() for s in os.getenv("GUARDIAN_ALERT_SOURCES", "detector").split(",")
)))
GUARDIAN_POLL_INTERVAL_SECS = int(os.getenv("GUARDIAN_POLL_INTERVAL_SECS", "15"))
GUARDIAN_BLOCK_MINUTES      = int(os.getenv("GUARDIAN_BLOCK_MINUTES", "30"))
# IPs/CIDRs that the guardian will never block, no matter the alert. Defaults
# only cover the gateway and this host itself — add your own devices before
# setting GUARDIAN_ENABLED=true.
GUARDIAN_WHITELIST = set(filter(None, os.getenv(
    "GUARDIAN_WHITELIST", "192.168.1.1,192.168.1.62"
).split(",")))
# Storm protection: pause auto-blocking if too many actions fire in a window.
GUARDIAN_CIRCUIT_MAX_ACTIONS = int(os.getenv("GUARDIAN_CIRCUIT_MAX_ACTIONS", "5"))
GUARDIAN_CIRCUIT_WINDOW_SECS = int(os.getenv("GUARDIAN_CIRCUIT_WINDOW_SECS", "600"))
# AdGuard Home enforcement backend
ADGUARD_URL      = os.getenv("ADGUARD_URL", "http://192.168.1.62:8001")
ADGUARD_USERNAME = os.getenv("ADGUARD_USERNAME", "")
ADGUARD_PASSWORD = os.getenv("ADGUARD_PASSWORD", "")


def setup_logging():
    """Configure logging. Call once at startup.

    No-op under pytest: pytest installs its own logging handlers (notably for
    `caplog`) at session start, and `logging.basicConfig(force=True)` /
    `logging.root.handlers.clear()` would silently drop them — turning
    `caplog.text` into an empty string for any test whose code path imports
    `src.api.main` (which calls this function at module load).
    """
    if "pytest" in sys.modules:
        return
    if LOG_FORMAT == "json":
        try:
            from pythonjsonlogger.json import JsonFormatter
            handler = logging.StreamHandler()
            handler.setFormatter(JsonFormatter(
                fmt="%(asctime)s %(levelname)s %(name)s %(message)s",
                rename_fields={"asctime": "timestamp", "levelname": "level"},
            ))
            logging.root.handlers.clear()
            logging.root.addHandler(handler)
            logging.root.setLevel(logging.INFO)
            return
        except ImportError:
            pass
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        force=True,
    )

# ── Validate configuration on import ──────────────────────────────────────────
_validate_config()
