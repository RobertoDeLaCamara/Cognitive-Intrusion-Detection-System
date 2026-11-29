# CNDS Network Sandbox

An isolated Docker environment that simulates a **complete home network** to test CNDS end to end: packet capture, multi-engine detection, Guardian auto-response (DNS blocking through AdGuard Home) and the visualisation dashboard.

Unlike the API-based sandbox (`sandbox/orchestrator.py`), this environment generates **real traffic** on a Docker network: the detector captures packets with Scapy exactly as it would in production.

---

## Topology

```
┌─────────────────────────────────────────────────────────────────────────┐
│  Docker Network: homenet (172.28.0.0/24)                                │
│                                                                         │
│  ┌─────────┐  ┌─────────┐  ┌──────────┐       ┌─────────────────────┐  │
│  │ laptop  │  │  phone  │  │ smart-tv │       │     attacker        │  │
│  │  .10    │  │  .11    │  │   .12    │       │      .66            │  │
│  │ (HTTP,  │  │ (DNS,   │  │ (UDP     │       │ (scans, floods,     │  │
│  │  SSH,   │  │  HTTPS) │  │  stream) │       │  injections, DoS)   │  │
│  │  DNS)   │  │         │  │          │       │                     │  │
│  └────┬────┘  └────┬────┘  └────┬─────┘       └──────────┬──────────┘  │
│       │             │            │                         │             │
│  ─────┼─────────────┼────────────┼─────────────────────────┼───────────  │
│       │             │            │                         │             │
│  ┌────┴─────────────┴────────────┴──────┐    ┌────────────┴──────────┐  │
│  │   AdGuard Home (DNS + enforcement)   │    │    CNDS Detector      │  │
│  │   172.28.0.2                         │    │    172.28.0.3         │  │
│  │   :53 (DNS) / :3000 (WebUI)         │    │    captures eth0      │  │
│  └──────────────────────────────────────┘    └───────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────┐
│  Docker Network: backend (internal, no capture)                          │
│  ┌──────────┐  ┌──────────┐  ┌───────────┐  ┌─────────────────────────┐│
│  │ postgres │  │ cnds-api │  │ dashboard │  │  detector (also)       ││
│  │          │  │  :8000   │  │  :8501    │  │                        ││
│  └──────────┘  └──────────┘  └───────────┘  └─────────────────────────┘│
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

### 1. Start the infrastructure and the legitimate clients

```bash
docker compose -f docker-compose.sandbox.yml up --build -d
```

This starts:
- PostgreSQL (database)
- AdGuard Home (DNS + enforcement)
- CNDS API + detector (with the Guardian enabled)
- Streamlit dashboard
- 3 clients generating legitimate traffic

### 2. Check that everything is running

```bash
docker compose -f docker-compose.sandbox.yml ps
```

### 3. Open the UIs

| Service | URL | Credentials |
|----------|-----|--------------|
| **CNDS Dashboard** | http://localhost:8501 | — |
| **CNDS API** (Swagger) | http://localhost:8000/docs | — |
| **AdGuard Home** | http://localhost:3000 | admin / sandbox123 |

### 4. Start the attacker

```bash
docker compose -f docker-compose.sandbox.yml --profile attack up -d attacker
```

The attacker runs cycles of 3-5 random attacks every 30 seconds:
- SYN scan (50+ ports)
- ICMP flood (100+ packets)
- SQL injection (real HTTP payloads)
- XSS (HTTP payloads)
- Path traversal / LFI
- SYN flood DoS
- UDP flood
- SSH brute force
- DNS enumeration
- Slow HTTP (Slowloris)

### 5. Watch the detection

```bash
# Alerts as they arrive
curl -s http://localhost:8000/api/alerts?limit=10 | python -m json.tool

# Statistics
curl -s http://localhost:8000/api/stats | python -m json.tool

# Detector logs
docker logs -f sandbox-detector

# Attacker logs
docker logs -f sandbox-attacker
```

### 6. Check that the Guardian blocks the attacker

```bash
# Mitigation actions
curl -s http://localhost:8000/api/dns-log | python -m json.tool

# AdGuard block list
curl -s -u admin:sandbox123 http://localhost:3000/control/access/list | python -m json.tool
```

You should see `172.28.0.66` (the attacker) in `disallowed_clients` once high-severity alerts have been raised.

### 7. Stop everything

```bash
docker compose -f docker-compose.sandbox.yml --profile attack down -v
```

---

## Configuration

`.env.sandbox` holds every parameter, tuned for a demo:

| Parameter | Sandbox value | Production default | Reason |
|-----------|---------------|------------|-------|
| `ENSEMBLE_THRESHOLD` | 0.40 | 0.55 | More sensitive → more alerts |
| `FLOW_TIMEOUT` | 30 | 120 | Flows are scored when they expire, so alerts come sooner |
| `ICMP_FLOOD_THRESHOLD` | 20 | 50 | `icmp_flood` fires with fewer packets |
| `PORT_SCAN_THRESHOLD` | 10 | 20 | SYN count inside one flow for the `syn_scan` rule (not the host-level `port_scan` rule, which uses `HOST_SCAN_PORTS`, default 15) |
| `ALERT_COOLDOWN_SECS` | 15 | 60 | Reserved: no runtime code reads it; duplicate folding is `DEDUP_WINDOW_SECS` |
| `GUARDIAN_MIN_SEVERITY` | high | critical | Blocks more aggressively |
| `GUARDIAN_BLOCK_MINUTES` | 5 | 30 | Quick rollback to iterate |
| `GUARDIAN_POLL_INTERVAL_SECS` | 5 | 15 | Reacts faster |
| `IP_BLOCKLIST` | 172.28.0.66 | _(empty)_ | Marks the attacker as critical (applies to `POST /api/predict` only) |

---

## File layout

```
docker-compose.sandbox.yml     # Full orchestration
.env.sandbox                   # Sandbox configuration
sandbox/net/
├── Dockerfile.client          # Legitimate client image
├── client_traffic.py          # Traffic generator: laptop, phone, smart-tv
├── Dockerfile.attacker        # Attacker image (nmap, hping3, scapy)
├── attacker_traffic.py        # 10 real attack types
└── adguard/
    └── conf/
        └── AdGuardHome.yaml   # Pre-seeded AdGuard configuration
```

---

## Expected detection flow

1. **Legitimate clients** generate normal traffic (DNS, HTTP, streaming) → few or no alerts, with low scores. The live baseline engine only trains once its window trigger is met (`BASELINE_MIN_*`), which a short sandbox run usually does not reach.

2. **The attacker** launches attacks → the detector sees:
   - Port scan (15+ distinct ports of one target within 60 s, `HOST_SCAN_PORTS`) → `port_scan` rule
   - ICMP flood (more than 20 ICMP packets in one flow) → `icmp_flood` rule
   - SQL injection in an HTTP payload → `payload:sql_injection` rule
   - SSH brute force (15+ connections within 60 s, `HOST_BRUTE_CONNS`) → `brute_force` rule

3. The **ensemble** combines the scores of all engines; a rule in `CRITICAL_RULES` forces score 1.0 → `critical` alert.

4. The **Guardian** sees a `high`+ alert from `172.28.0.66`:
   - Checks that it is not whitelisted ✓
   - Calls the AdGuard API → adds it to `disallowed_clients`
   - Writes a row in `mitigation_actions` with `expires_at` = now + 5 min

5. **Auto-rollback**: after 5 minutes, `guardian_expiry_loop` removes the block.

---

## Troubleshooting

**The detector captures no traffic:**
- Check which network `eth0` is: `docker exec sandbox-detector ip addr`. Docker does not always give the interfaces in the YAML order, so `eth0` can be the `backend` network instead of `homenet`.
- The detector needs `cap_add: NET_ADMIN, NET_RAW`

**AdGuard does not start:**
- If you already used the `adguard/work` directory, it can conflict. Clean it: `rm -rf sandbox/net/adguard/work/*`

**The Guardian does not block:**
- Check `GUARDIAN_ENABLED=true` in the logs: `docker logs sandbox-detector | grep -i guardian`
- Check that there are high/critical alerts: `curl localhost:8000/api/alerts?severity=high`
- Check detector → AdGuard connectivity: `docker exec sandbox-detector curl http://172.28.0.2:3000/control/access/list`

**The attacker raises no alerts:**
- The attacker waits 15 s before its first cycle → give it time
- Flows are scored only when they expire (`FLOW_TIMEOUT`, 30 s in the sandbox), so an alert arrives at least that long after the attack

---

## Differences from the API sandbox (`sandbox/orchestrator.py`)

| Aspect | API sandbox | Network sandbox (this one) |
|---------|---------------|----------------------|
| Traffic | Synthetic, HTTP POST to `/api/predict` | Real packets captured by Scapy |
| Feature extraction | Skipped (precomputed features) | Full (flow, host, payload, JA3) |
| Guardian | Not exercised (no AdGuard) | Works with a real AdGuard |
| Duration | 2-30 min | Continuous (while running) |
| Purpose | CI / quick demo | Realistic E2E validation |
