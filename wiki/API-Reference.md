# API Reference

FastAPI application at `src/api/main.py`. Default port: **8000**. Interactive docs: `/docs` (Swagger) and `/openapi.json`.

> This page and [REST API](REST-API.md) cover the same endpoints. This one is the per-endpoint reference (parameters, bodies, responses); REST API is the quick table plus curl examples. Both were checked against `src/api/routers/*.py`.

## Authentication

At least one mechanism must be configured: the API refuses to start with neither `API_KEY` nor `JWT_SECRET` unless `AUTH_DISABLED=true` (lab use only), which leaves every endpoint open.

| Mechanism | Env Var | Header / Param | Scope |
|-----------|---------|----------------|-------|
| API key (legacy) | `API_KEY` | `X-API-Key: <key>` | Every HTTP route except `/health`, `/docs`, `/openapi.json`, `/metrics` and `/api/auth/token`. The other `/api/auth/*` routes (user management) are exempt only when `JWT_SECRET` is also set, because then the admin role guards them; with `API_KEY` alone they need the key. `/ws/alerts` authenticates inside its own handler |
| JWT | `JWT_SECRET` | `Authorization: Bearer <token>` | Every route except `/health`, `/metrics` and `/api/auth/token` (role table below), plus `/ws/alerts` through `?token=` |

### JWT roles

Tokens carry a `role` claim: `admin`, `analyst` or `viewer`. A route with `require_role(...)` returns 401 when the token is missing/invalid and 403 when the role is not allowed. Every API route except `/health`, `/metrics` and `/api/auth/token` declares a role, so a valid token is always required.

| Route | Roles allowed (when `JWT_SECRET` is set) |
|---|---|
| `GET /api/alerts/export`, `GET /api/feedback-export` | admin, analyst |
| `POST /api/incidents`, `PATCH /api/incidents/{id}` | admin, analyst |
| `POST /api/suppression-rules` | admin, analyst |
| `DELETE /api/suppression-rules/{rule_id}` | admin |
| `GET /api/baseline/status`, `GET /api/baseline/windows` | admin, analyst, viewer |
| `POST`/`GET /api/auth/users`, `DELETE /api/auth/users/{user_id}` | admin |
| `GET /api/alerts`, `GET /api/alerts/{id}`, `GET /api/alerts/trends`, `GET /api/incidents`, `GET /api/stats`, `GET /api/suppression-rules`, `GET /api/adaptive-weights`, `GET /api/dns-log`, `GET /api/engines`, `GET /api/drift-status`, `GET /api/feedback-stats`, `GET /api/assets` | admin, analyst, viewer |



| `PATCH /api/alerts/{id}`, `POST /api/predict` | admin, analyst |

There is no bootstrap user: the first `admin` has to be inserted directly into the `users` table (password hashed with bcrypt), because `POST /api/auth/users` itself needs an admin token once `JWT_SECRET` is set.

### `POST /api/auth/token`

JSON body (not form-encoded). Returns 501 if `JWT_SECRET` is not configured, 401 on bad credentials.

```bash
curl -X POST http://localhost:8000/api/auth/token \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "secret"}'
# {"access_token": "<jwt>", "token_type": "bearer"}
```

### User management (admin)

- `POST /api/auth/users` body `{"username", "password", "role"}` (`role` defaults to `viewer`; 400 on an unknown role, 409 on a duplicate username)
- `GET /api/auth/users` lists users (`id`, `username`, `role`, `is_active`)
- `DELETE /api/auth/users/{user_id}` returns `{"status": "deleted"}` or 404

---

## Health

### `GET /health`

Always open. Returns engine availability and capture statistics (`capture_stats` is `null` unless the API runs inside `main.py --api`).

```json
{
  "status": "ok",
  "engines": {
    "supervised": true,
    "isolation_forest": true,
    "lstm": false,
    "rules": true
  },
  "capture_stats": null
}
```

The baseline engine is not listed here; see `GET /api/baseline/status`.

---

## Prediction

### `POST /api/predict`

Run the supervised, Isolation Forest, LSTM and rules engines on pre-extracted features and (for anomalies) persist an alert. Useful for testing and integration. All fields except `src_ip` are optional.

| Field | Type | Notes |
|---|---|---|
| `src_ip` | string | Required, must be a valid IP (else 422) |
| `dst_ip` | string | Optional, validated as an IP |
| `src_port`, `dst_port`, `protocol` | int | Optional |
| `flow_features` | float[76] | Exactly 76 values; enables supervised + rules |
| `host_features` | float[18] | Exactly 18 values; enables Isolation Forest + LSTM |
| `payload_features` | float[10] | Exactly 10 values |
| `payload_matches` | string[] | Pattern names, e.g. `["sql_injection"]` |

```json
{
  "src_ip": "192.168.1.50",
  "dst_ip": "10.0.0.1",
  "dst_port": 80,
  "protocol": 6,
  "host_features": [45.2, 5200.0, 115.0, 800.0, 452, 52000, 0.02, 0.005, 12.0, 10.0, 0.9, 0.1, 0.0, 3.0, 0.2, 3.5, 80.0, 200.0]
}
```

**Response** (`PredictResponse`) for the request above, run against the bundled models (output of a real call; only the Isolation Forest is active because only `host_features` were sent; `supervised`/`rules` appear when `flow_features` is supplied, `lstm` once its per-IP buffer is warm):

```json
{
  "src_ip": "192.168.1.50",
  "ensemble_score": 0.663,
  "is_anomaly": true,
  "severity": "medium",
  "attack_type": null,
  "engine_scores": {
    "supervised": null, "isolation_forest": 0.663, "lstm": null, "rules": null,
    "attack_type": null, "triggered_rules": []
  },
  "active_engines": ["isolation_forest"],
  "alert_id": 1,
  "src_geo": null,
  "mitre_techniques": [],
  "ja3_hash": null
}
```

Behaviour worth knowing:

- Addresses in `IP_ALLOWLIST` return score 0 with no engines; addresses in `IP_BLOCKLIST` return score 1.0, `severity: "critical"`, `attack_type: "Blocklisted"` (no alert row is written for either).
- The score is multiplied by `CONFIDENCE_DECAY_FACTOR` per repeat from the same IP inside `CONFIDENCE_DECAY_WINDOW`.
- A repeat `(src_ip, attack_type, triggered rules)` inside `DEDUP_WINDOW_SECS` returns `alert_id: null`; so does a match against a suppression rule, in which case the alert is not stored and the response carries `suppressed: true` and `suppression_reason` (`rule #<id>: <reason>`).
- A persisted alert is broadcast on `/ws/alerts`, correlated into incidents and sent to webhook/Telegram/ntfy if its severity meets `NOTIFY_MIN_SEVERITY`.
- This path does not run the baseline engine or the threat-intel check; the live-capture pipeline does.

---

## Alerts

### `GET /api/alerts`

List alerts, newest first.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `severity` | string | — | `low`, `medium`, `high`, `critical` |
| `src_ip` | string | — | Exact source IP |
| `acknowledged` | bool | — | Acknowledged / unacknowledged |
| `start` | datetime | — | Inclusive lower bound, ISO 8601. Naive values are UTC. |
| `end` | datetime | — | Inclusive upper bound, ISO 8601. Naive values are UTC. `start` after `end` returns 422. |
| `hours` | int | — | Only alerts from the last N hours; `1 <= hours <= 87600` (10 years), otherwise 422 |
| `limit` | int | 50 | Max results, `le=500` |
| `offset` | int | 0 | Pagination offset |

There is no `attack_type` filter and no default time window. All filters combine with AND; if both `hours` and `start` are given, both lower bounds apply.

```bash
curl "http://localhost:8000/api/alerts?severity=high&hours=6&acknowledged=false"
curl "http://localhost:8000/api/alerts?start=2026-10-01T00:00:00Z&end=2026-10-02T00:00:00Z"
```

Each item (`AlertOut`): `id`, `timestamp`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `attack_type`, `severity`, `ensemble_score`, `engine_scores`, `triggered_rules`, `acknowledged`, `label` (`tp`, `fp`, `unknown` or null), `notes`, `incident_id`, `src_geo`, `mitre_techniques`, `ja3_hash`, `source` (`detector` for the capture pipeline, `api` for `POST /api/predict`, `logwatch` for log-based alerts) and `src_asset_type`.

### `GET /api/alerts/{alert_id}`

Single alert (`AlertDetailOut`): the fields above plus `protocol`, `payload_matches`, the stored feature vectors `flow_features` (76) and `host_features` (18), and their names in `flow_feature_names` / `host_feature_names`. The vectors are null for alerts stored without them. 404 if unknown.

### `PATCH /api/alerts/{alert_id}`

Update any of `acknowledged`, `label` (`tp`, `fp`, `unknown`), `notes`, `incident_id`. This is also how an alert is linked to an incident.

```json
{"acknowledged": true, "notes": "Confirmed DoS from 192.168.1.50", "incident_id": 3}
```

### `GET /api/alerts/export`

Bulk export (requires `admin` or `analyst` when JWT is on).

| Parameter | Values | Default |
|-----------|--------|---------|
| `format` | `csv`, `json` | `json` |
| `severity` | string | — |
| `src_ip` | string | — |
| `hours` | int, `1..87600` | — (no time filter) |
| `limit` | int, `le=10000` | 1000 |

Returned as a download (`alerts.csv` / `alerts.json`). There is no `start`/`end` here.

### `GET /api/alerts/trends`

| Parameter | Default | Description |
|-----------|---------|-------------|
| `hours` | 24 | Lookback window, 1–168 |
| `bucket` | `hour` | `hour` or `day` |

Response: `{"bucket": "hour", "hours": 24, "data": {"2026-10-01T10:00:00Z": {"total": 3, "by_severity": {"high": 2, "medium": 1}}}}`.

### `GET /api/stats`

`{"total_alerts": N, "unacknowledged": N, "by_severity": {"low": N, "medium": N, "high": N, "critical": N}}`

---

## Incidents

### `GET /api/incidents`

List incidents, newest first. Query: `limit` (default 20, max 200), `status` (`open`, `investigating`, `resolved`, `closed`). There is no `severity` filter.

### `POST /api/incidents`

Create an incident (201; `admin`/`analyst` when JWT is on).

```json
{"title": "DDoS campaign", "description": "...", "severity": "critical", "assigned_to": "analyst@example.com"}
```

### `PATCH /api/incidents/{id}`

Update `status`, `notes` and/or `assigned_to` (`admin`/`analyst` when JWT is on). Status only moves forward through `open` → `investigating` → `resolved` → `closed` (steps may be skipped); a backward move returns 409 and an unknown id 404. `resolved_at` is set automatically the first time the status reaches `resolved` or `closed`.

```json
{"status": "resolved", "notes": "Blocked at the firewall"}
```

Incidents are also created automatically by correlation when one source IP reaches `CORRELATION_THRESHOLD` alerts inside `CORRELATION_WINDOW_SECS` (title `Correlated attack from <ip>`); this happens on the `/api/predict` path.

---

## Suppression rules

### `GET /api/suppression-rules`

Rules that have not expired yet.

### `POST /api/suppression-rules`

Create a rule (201; `admin`/`analyst`). All match fields are optional but at least one is required: `src_ip`, `dst_ip`, `src_port` and `dst_port` (1-65535), `attack_type`, `min_severity`. `src_port` matches the replies of a service (the service port is the source port of the reply, whose destination port is ephemeral). `duration_minutes` defaults to 120 (1–10080, i.e. at most 7 days); a *narrow* rule (`src_ip` or `dst_ip` together with `src_port` or `dst_port`) may last up to 525600 minutes (365 days). The server computes `expires_at`; clients do not send it.

```json
{
  "src_ip": "192.168.1.20",
  "dst_port": null,
  "attack_type": null,
  "min_severity": null,
  "reason": "Scheduled vulnerability scan",
  "duration_minutes": 240
}
```

### `DELETE /api/suppression-rules/{rule_id}`

204 on success (`admin`), 404 if unknown. Expired rules are purged by a background task every 5 minutes.

Suppression is applied on the `/api/predict` path and to alerts written by the detector (a suppressed detector alert is not stored; the detector logs it at INFO level with the id of the rule). `dst_port` and `src_port` come from the Alembic revisions `a8b9c0d1e2f3` and `b9c0d1e2f3a4`, which the API applies at startup: recreate `api` before the detector, and create `src_port` rules only once the detector runs the new code (an older detector ignores the field and matches more broadly).

---

## Adaptive weights

### `GET /api/adaptive-weights`

Returns `{"status": "ok", "weights": {...}}` or `{"status": "insufficient_data", "weights": null}`. Requires `ADAPTIVE_WEIGHTS_ENABLED=true` and at least `ADAPTIVE_MIN_SAMPLES` (default 100) acknowledged alerts. The weights cover supervised / isolation_forest / lstm / rules only and are informational: nothing applies them automatically.

### `GET /api/engines`

Registered detection engines: `{"engines": [{"name", "enabled", "class", "weight", "adaptive_weight"}, ...]}` for `supervised`, `isolation_forest`, `lstm`, `baseline` and `rules`. `enabled` is the engine's `is_available` (rules is always true), `weight` the configured ensemble weight before redistribution, and `adaptive_weight` the value from `/api/adaptive-weights` (null until there are enough acknowledged alerts).

### `GET /api/drift-status`

Input drift of the supervised model: for each of the 76 flow features, the live mean (tumbling windows of `DRIFT_WINDOW_FLOWS`, default 5000 flows) against the training mean kept in the FT-Transformer scaler, measured in training standard deviations (`shift_std`). A feature is `drifted` at `shift_std >= DRIFT_FEATURE_Z` (default 1.0); the verdict is `warning` at `DRIFT_WARN_FRACTION` (10%) of drifted features and `critical` at `DRIFT_CRIT_FRACTION` (25%). Response: `status` (`ok`, `warming_up`, `no_baseline`, `disabled`), `verdict`, `drifted_features`, `drifted_fraction`, `flows_in_window`, `thresholds` and `features[]` (`name`, `train_mean`, `live_mean`, `shift_std`, `drifted`). When a window closes with a worse verdict, a notice goes out on the webhook/Telegram channels. It reads the capture pipeline's in-process state, so, like `/api/baseline/status`, it is populated only when the API and detector run in one process (`main.py --api`); there is no baseline with the RF fallback.

### Analyst feedback

`PATCH /api/alerts/{id}` accepts `label`: `tp`, `fp` or `unknown`. Labels feed `GET /api/adaptive-weights` (an `fp` label counts like a "false positive" note) and the training export.

`GET /api/feedback-stats` returns `tp_count`, `fp_count`, `unknown_count`, `exportable_rows` (labeled tp/fp alerts that kept their 76 flow features), `next_retrain_threshold` (`FEEDBACK_RETRAIN_THRESHOLD`, default 500 labeled alerts) and `retrain_ready`.

`GET /api/feedback-export` (admin/analyst) returns a CSV: the 76 flow features in `FlowExtractor` order, `label` (1 = tp, 0 = fp), `attack_type` and `alert_id`. Alerts created before this change have no stored features and are skipped. Retraining itself is manual: feed the CSV to your training script.

### `GET /api/assets`

LAN asset inventory built from completed flows (private addresses only). Query: `classification` (`server`, `workstation`, `iot`, `unknown`), `limit` (default 50, max 500), `offset`. Response: `{"total": N, "assets": [{"ip", "classification", "first_seen", "last_seen", "is_new", "alert_count", "risk_score", "flows_out", "flows_in"}]}`, newest `last_seen` first. `is_new` is true when the host was first seen in the last 24 h. `risk_score` (0–100) sums alert severities (low 1, medium 3, high 7, critical 15). Classification is a heuristic over traffic direction, peers and ports and stays `unknown` below 10 flows. Alerts also carry `src_asset_type` with the source host's classification (null when the host is not in the inventory). Counters are kept in memory and merged into `host_profiles` every `ASSET_FLUSH_SECS` (60), so profiles survive restarts; `ASSET_INVENTORY_ENABLED=false` turns it off.

---

## Baseline

### `GET /api/baseline/status`

Collector progress, trigger thresholds/ratios and ETA, loaded baseline-engine info, and a drift score versus the last trained window (`verdict`: `nominal`, `warning`, `critical`). Fields are `null` when the collector is disabled.

### `GET /api/baseline/windows`

`{"windows": [...], "total": N}`, most recent first. Query `limit` 1–20 (default 20).

---

## DNS log

### `GET /api/dns-log`

Queries captured by the detector when `DNS_LOGGING_ENABLED=true`; optional `src_ip` filter. The log lives in the memory of the process that captures, so an API running in a different container (the default compose layout) returns an empty log.

---

## WebSocket — real-time alert stream

### `WS /ws/alerts`

Broadcasts alerts persisted through `POST /api/predict`. When `JWT_SECRET` is set, connect with `?token=<JWT>` (the API key is not accepted in its place). With `API_KEY` only, send the `X-API-Key` header, or `?key=<API_KEY>` from clients that cannot set headers. The handler does this check itself, because the HTTP key middleware does not run for WebSockets. It closes with 4001 (missing token or key), 4003 (invalid or expired) or 4029 (more than 100 clients).

```javascript
const ws = new WebSocket('ws://localhost:8000/ws/alerts');
ws.onmessage = (event) => {
  const alert = JSON.parse(event.data);
  console.log(alert.attack_type, alert.severity, alert.src_ip);
};
```

Message fields: `id`, `src_ip`, `dst_ip`, `ensemble_score`, `severity`, `attack_type`, `triggered_rules`, `timestamp`, `src_geo`. Alerts written by the live-capture process are not pushed here; they appear in `GET /api/alerts`.

---

## Observability

### `GET /metrics`

Registered only when `PROMETHEUS_ENABLED=true` (`prometheus-client` is in `requirements.txt` and the image). Open by default; when `METRICS_TOKEN` is set the scraper must send `Authorization: Bearer <token>` (401 otherwise). Main series:

| Metric | Type | Labels |
|--------|------|--------|
| `cnds_http_requests_total` | Counter | method, endpoint, status |
| `cnds_http_request_duration_seconds` | Histogram | method, endpoint |
| `cnds_alerts_total` | Counter | severity, engine |
| `cnds_alerts_suppressed_total` | Counter | reason (`dedup`, `suppression_rule`) |
| `cnds_ensemble_score` | Histogram | is_anomaly |
| `cnds_baseline_*` | Gauges | collector, trigger progress, engine and drift state |

OpenTelemetry traces are exported to `OTEL_EXPORTER_OTLP_ENDPOINT` if set.

---

## Rate limiting

Per-client-IP sliding window, in memory (`src/api/rate_limit.py`). Set `RATE_LIMIT_REQUESTS` to 0 to disable.

| Variable | Default | Description |
|----------|---------|-------------|
| `RATE_LIMIT_REQUESTS` | 60 | Requests per window |
| `RATE_LIMIT_WINDOW` | 60 | Window in seconds |

Returns HTTP 429 with a `Retry-After` header when exceeded. `/health`, `/docs`, `/openapi.json` and `/metrics` are exempt.

---

## Error responses

| Code | Meaning |
|---|---|
| 400 | Bad request, e.g. unknown role on `POST /api/auth/users` |
| 401 | Missing/invalid API key, missing/invalid/expired token |
| 403 | Authenticated but role not allowed |
| 404 | Alert / incident / user / suppression rule not found |
| 409 | Username already exists; backward incident status change |
| 422 | Request validation error (Pydantic): bad IP, out-of-range `hours`, `start` after `end`, ... |
| 429 | Rate limit exceeded |
| 501 | `POST /api/auth/token` while `JWT_SECRET` is unset |

Error body: `{"detail": "Human-readable error message"}` (a list of objects for 422).

## WebSocket client example (Python)

```python
import asyncio, json, websockets

async def stream_alerts():
    # JWT: ?token=<JWT>. API key only: ?key=<API_KEY> (or the X-API-Key header). AUTH_DISABLED: no parameter.
    uri = "ws://localhost:8000/ws/alerts?token=eyJ..."
    async with websockets.connect(uri) as ws:
        async for message in ws:
            alert = json.loads(message)
            print(f"[{alert['severity']}] {alert['attack_type']} from {alert['src_ip']}")

asyncio.run(stream_alerts())
```
