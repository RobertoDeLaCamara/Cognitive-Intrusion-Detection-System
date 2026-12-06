# Logwatch runbook

Logwatch detects attacks on exposed services from their logs (sign-up floods, login brute force,
admin access or token creation from unknown addresses). It reads the logs from Loki, so no agent
runs next to the service. Design and components: [engines.md §5](engines.md).

## How it runs

```
Loki (query_range) --> LokiSource --> parser (gitea.py) --> LogRuleEngine --> persist_alert() --> DB + notify_alert()
```

- It runs inside the API process: the lifespan in `src/api/main.py` starts `logwatch_loop()` only
  when `LOKI_URL` is set. The capture pipeline (`main.py`) does not run it.
- The host running the API needs HTTP access to Loki.
- Alerts are stored with `source="logwatch"`. The Guardian ignores them unless
  `GUARDIAN_ALERT_SOURCES` lists `logwatch`, so logwatch never blocks anything by default.
- Alerts reach ntfy, webhooks and Telegram like any other alert once their severity reaches
  `NOTIFY_MIN_SEVERITY`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `LOKI_URL` | empty (disabled) | Loki base URL, for example `http://192.168.1.147:3100` |
| `LOKI_USER`, `LOKI_PASSWORD` | empty | Basic auth, if Loki needs it |
| `LOGWATCH_STREAMS` | `{"gitea": "{container=\"gitea\"}"}` | JSON map: service name (selects the parser) to LogQL stream selector. A service without a parser stops startup |
| `LOGWATCH_POLL_SECS` | `60` | Seconds between polls |
| `LOGWATCH_TRUSTED_CIDRS` | private ranges, Tailscale `100.64.0.0/10`, loopback | Sources that `untrusted_only` rules ignore. Add your own public IPs |
| `LOGWATCH_RULES_DIR` | empty (shipped `src/logwatch/rules`) | Directory of rule YAML files. An invalid rule stops startup |
| `LOGWATCH_BATCH` | `1000` | Entries per Loki request |
| `LOGWATCH_BACKFILL_SECS` | `86400` | History read on first start, to prime the 24 h windows |
| `LOGWATCH_LAG_SECS` | `15` | Newest seconds ignored, because log shippers deliver late |
| `LOGWATCH_SILENT_POLLS` | `30` | Empty polls in a row before a `logwatch_source_silent` alert |
| `LOGWATCH_QUIET_HOURS` | `{}` | JSON `{"service": "HH:MM-HH:MM"}`: daily window when the service is expected to be down (for example a host switched off at night). Empty polls inside it do not count, and the count restarts when it ends. Unknown services stop startup |
| `LOGWATCH_QUIET_TZ` | `UTC` | Time zone of `LOGWATCH_QUIET_HOURS`, e.g. `Europe/Madrid` |

## Deploying

1. Check that the API host reaches Loki and that the stream exists:
   ```bash
   curl -s http://<loki>:3100/ready
   curl -s -G http://<loki>:3100/loki/api/v1/series --data-urlencode 'match[]={container="gitea"}'
   ```
2. Set `LOKI_URL` (and `LOGWATCH_TRUSTED_CIDRS` with your public IPs) in the API `.env`, then
   recreate the API container.
3. Confirm the start in the API log: `logwatch enabled (Loki at ...)` and
   `logwatch started: services=['gitea'] every 60s`.
4. Watch the metrics on `/metrics`: `cnds_logwatch_events_total{service="gitea"}` must grow;
   `cnds_logwatch_poll_errors_total` should stay flat.

A restart re-reads `LOGWATCH_BACKFILL_SECS` of history. Alerts already stored inside the rule
cooldown are not stored again, so restarts do not duplicate alerts.

## Health alerts

| Rule | Meaning | First check |
|---|---|---|
| `logwatch_source_unreachable` | 5 polls in a row failed | Loki up? Network from the API host? `LOKI_URL` correct? |
| `logwatch_source_silent` | `LOGWATCH_SILENT_POLLS` polls with no lines | Is the service running? Is the log shipper sending it? Does the selector still match (labels change when a container is renamed)? If the host is down on a schedule, set `LOGWATCH_QUIET_HOURS` |

Each is raised once and re-armed when data flows again.

## New-address logins (`gitea_login_new_ip`)

A successful login (`POST /user/login` answered with a 303 redirect) from an address outside
`LOGWATCH_TRUSTED_CIDRS` raises a high alert the first time that address is seen, and never
again for it. The known addresses are the `src_ip` of the stored alerts of this rule, loaded at
start before any log line is read; if the database is unreachable the watcher retries and does
not poll Loki meanwhile. To forget an address, delete its alert. The Gitea access log carries no
user name, so this is per address, not per account, and there is no country check. If you log in
from outside often, add your public IP to `LOGWATCH_TRUSTED_CIDRS` or acknowledge the first alert
of each new address.

## Tuning rules

Rules live in `src/logwatch/rules/*.yaml` (format in [engines.md §5](engines.md)). Test a change
against real logs before deploying it; the replay tool uses event time, so it gives the same alerts
as live watching:

```bash
# From log files
zcat gitea.log.*.gz | python -m src.logwatch.replay --service gitea --tz Europe/Madrid \
    --trusted 192.168.0.0/16,172.16.0.0/12 -

# From Loki: export a day of lines first
logcli query --from="$(date -d '-24 hours' -Iseconds)" --limit=100000 -o raw \
    '{container="gitea"}' > /tmp/gitea.log
python -m src.logwatch.replay --service gitea /tmp/gitea.log
```

## Adding a service

1. Write a parser `src/logwatch/<service>.py` with `SERVICE = "<service>"` and
   `parse_line(line, ts=None) -> LogEvent | None` (return `None` for lines that are not requests).
2. Register it in `PARSERS` in `src/logwatch/service.py` and in `src/logwatch/replay.py`.
3. Add `rules/<service>.yaml`, tune it with the replay tool, and add tests next to
   `tests/test_logwatch_*.py`.
4. Add the stream to `LOGWATCH_STREAMS`.
