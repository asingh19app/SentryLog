# SentryLog — Mini SIEM for Log-Based Threat Detection

A self-contained Security Information and Event Management (SIEM) tool that
ingests heterogeneous security logs — Linux `auth.log`, Apache/Nginx access
logs, and Windows Event Log JSON — normalizes them into a common schema,
runs them through seven MITRE ATT&CK-aligned detection rules, and surfaces
findings in an analyst dashboard with drill-down to the underlying raw
events.

The project is structured the way a real SOC tool would be: parsers are
modular, rules are stateless functions over a normalized event stream, the
detection engine is a separate loadable module, and persistence is
clean enough to swap SQLite for Postgres or Elasticsearch without touching
rule code.

---

## Detection rules

| ID    | Rule                                       | MITRE ATT&CK   | Severity | What it catches |
| ----- | ------------------------------------------ | -------------- | -------- | --------------- |
| R001  | SSH Brute Force                            | T1110.001      | high     | ≥5 failed auths from one IP in 10 minutes (Linux + Windows) |
| R002  | Successful Login After Repeated Failures   | T1110 / T1078  | critical | Successful login from an IP that just failed ≥3 times for the same user |
| R003  | Login From Unusual Country                 | T1078          | medium   | User logs in from a country never seen for them before |
| R004  | Web Vulnerability Scanner                  | T1595.002      | medium   | ≥10 HTTP 4xx responses from one IP in 5 minutes (directory enumeration) |
| R005  | Offensive Security Tool User-Agent         | T1595.002      | high     | UA string matches sqlmap, nikto, masscan, nmap, gobuster, hydra, etc. |
| R006  | Off-Hours Privileged Activity              | T1078          | low      | sudo / Windows privilege assignment outside business hours |
| R007  | Suspicious Privileged Command              | T1548 / T1003  | high     | sudo invoking `/etc/shadow`, sudoers edits, `wget`/`curl http`, SUID enumeration |

Each rule is documented in its own file under `server/rules/` with the
threshold logic, the MITRE technique it maps to, and the rationale.

---

## Stack

| Layer       | Tech                                                           |
| ----------- | -------------------------------------------------------------- |
| Backend     | Python 3.10+ · FastAPI · Pydantic                              |
| Parsers     | Regex + stdlib (`ipaddress`, `datetime`, `json`)               |
| Persistence | SQLite (single file at `server/db/sentrylog.db`)               |
| Frontend    | Vanilla JS · HTML/CSS (no build step, no bundler, no framework)|
| GeoIP       | Offline CIDR → country lookup using stdlib `ipaddress`         |

No build system, no external services, no Node modules.

---

## Setup

You'll need Python 3.10+.

```bash
# 1. Clone and enter
git clone <your-repo-url> sentrylog
cd sentrylog

# 2. Virtual environment
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 3. Install
pip install -r requirements.txt

# 4. Run
uvicorn server.main:app --reload --port 8000
```

Open <http://localhost:8000>.

In the dashboard, click **Load sample data** in the top right. The server
ingests the three bundled log files, runs every rule against them, and
populates the Overview, Alerts, and Events tabs. From there:

- Click any alert card to drill into the raw underlying log lines
- Filter alerts by severity using the chips at the top of the Alerts tab
- Filter events by source on the Events tab
- The **Detection Rules** tab shows every rule with its MITRE mapping and
  threshold logic

---

## What the sample data demonstrates

The three sample log files are crafted to tell a coherent attack story so
every rule fires:

| Actor                    | What they do                                                   | Rules that fire |
| ------------------------ | -------------------------------------------------------------- | --------------- |
| **185.220.101.45 (DE)**  | Tor exit node. Hammers SSH with 9 failed logins, then probes the web app with Nikto and sqlmap | R001, R004, R005 |
| **91.240.118.211 (RU)**  | Brute-forces SSH and scans web endpoints with masscan          | R001, R005      |
| **person4 (41.215.118.72, KE)** | Brute-forces successfully, then runs `cat /etc/shadow` and `wget` from a remote IP | R002 (critical), R007 |
| **person1** (off-hours) | Edits `/etc/sudoers` at 11:51 PM                               | R006, R007      |
| **person2** (off-hours)   | Enumerates SUID binaries at 02:34 AM                           | R006, R007      |
| **person3** (legitimate user) | Logs in from US (baseline), then later from RU (anomaly)    | R003            |

Result on a clean run: **102 events parsed**, **14 alerts fired** — one
critical, nine high, two medium, two low. The Overview tab shows the mix
and the top source IPs sorted by event volume.

---

## Architecture

### How a log file becomes an alert

```
samples/auth.log    ┐
samples/access.log  ├──►  parsers/  ──►  NormalizedEvent  ──►  SQLite
samples/*.jsonl     ┘     (regex /              (Pydantic)         │
                          json parsing)                            │
                                                                   ▼
                                                              detection
                                                                engine
                                                                   │
                                                                   ▼
                                                                Alert
                                                                   │
                                                                   ▼
                                                              SQLite (alerts table)
                                                                   │
                                                                   ▼
                                                              FastAPI /api/*
                                                                   │
                                                                   ▼
                                                              dashboard
```

Two intentional architectural choices:

**1. Every log source is normalized into one shape.** All parsers emit
`NormalizedEvent` objects (`server/models.py`) with the same fields
regardless of source: `timestamp`, `user`, `src_ip`, `action`, `outcome`,
etc. Detection rules don't know or care whether an event came from
auth.log or a Windows 4625 record — they query the normalized shape.
This is what allows R001 (SSH Brute Force) to fire on both Linux
password failures and Windows logon failures with the same rule code.

**2. Rules are stateless functions over the full event stream.** Every
rule implements one method: `evaluate(events) -> list[Alert]`. The
detection engine (`server/engine.py`) sorts events by timestamp and runs
each rule over the whole stream. The simplicity makes rules easy to
write and easy to reason about; in production this is replaced by a
streaming/windowed engine but the rule logic doesn't change.

### Project layout

```
sentrylog/
├── README.md                                    ← this file
├── LICENSE
├── requirements.txt
├── .gitignore
├── server/
│   ├── main.py                                  ← FastAPI app + all endpoints
│   ├── models.py                                ← NormalizedEvent + Alert Pydantic models
│   ├── db.py                                    ← SQLite persistence
│   ├── engine.py                                ← rule loader + dispatcher
│   ├── ingest.py                                ← log-file ingestion entry points
│   ├── geoip.py                                 ← offline CIDR → country lookup
│   ├── data/asn_country.json                    ← tiny GeoIP database
│   ├── parsers/
│   │   ├── auth_log.py                          ← Linux SSH / sudo / PAM parser
│   │   ├── access_log.py                        ← Apache/Nginx combined log format
│   │   └── windows_events.py                    ← Windows Event Log JSON parser
│   └── rules/
│       ├── base.py                              ← Rule base class
│       ├── ssh_bruteforce.py                    ← R001
│       ├── successful_after_failures.py         ← R002
│       ├── geo_anomaly.py                       ← R003
│       ├── web_scanner.py                       ← R004
│       ├── suspicious_user_agent.py             ← R005
│       ├── off_hours_admin.py                   ← R006
│       └── suspicious_privileged_command.py     ← R007
├── samples/
│   ├── auth.log                                 ← sample Linux auth log
│   ├── access.log                               ← sample Apache access log
│   └── windows-events.jsonl                     ← sample Windows events
└── public/
    ├── index.html                               ← dashboard
    ├── app.js                                   ← dashboard logic
    └── style.css                                ← styling
```

### Normalized event schema

Every parser converts its native format into this:

| Field            | Notes                                              |
| ---------------- | -------------------------------------------------- |
| `timestamp`      | naive UTC; parsers normalize timezone-aware sources |
| `source`         | `auth_log` / `access_log` / `windows_event`        |
| `user`           | the principal that did the action                  |
| `src_ip`         | source IP if applicable                            |
| `src_country`    | populated by GeoIP enrichment in the parser        |
| `action`         | `ssh_login`, `sudo`, `http_request`, `logon`, etc. |
| `outcome`        | `success` / `failure` / `info`                     |
| `host`           | destination host or service                        |
| `target_user`    | the user being switched-to (sudo target)           |
| `http_status`, `http_path`, `http_method`, `user_agent` | HTTP-specific |
| `process`        | command or process name                            |
| `raw`            | the original unparsed line, kept for forensic display |

### Adding your own detection rule

1. Create `server/rules/my_rule.py` extending `Rule` from `base.py`.
2. Set `rule_id`, `rule_name`, `mitre_technique`, and `description`.
3. Implement `evaluate(self, events)` returning a list of `Alert` objects.
4. Add an instance to the `RULES` list in `server/engine.py`.
5. Restart the server (or `--reload` will pick it up).

The existing rule files are short — each one is around 50–90 lines —
because they only have to do detection, not parsing or persistence.

### Adding your own log source

1. Create `server/parsers/my_format.py` exporting `parse_file(path)` that
   yields `NormalizedEvent` objects.
2. Map your format's fields onto the normalized schema. The richer the
   mapping, the more rules can fire on your data.
3. Add an `ingest_my_format()` helper to `server/ingest.py`.
4. Add an `EventSource` enum entry in `models.py` if needed.

---

## API reference

| Method | Path                          | Purpose                                              |
| ------ | ----------------------------- | ---------------------------------------------------- |
| POST   | `/api/ingest/samples`         | Load all 3 sample files and run all rules            |
| POST   | `/api/scan`                   | Re-run rules over current events                     |
| POST   | `/api/reset`                  | Clear events and alerts                              |
| GET    | `/api/events`                 | Paginated events with filters (source, ip, user)     |
| GET    | `/api/alerts`                 | Alerts list with filters (severity, rule)            |
| GET    | `/api/alerts/{id}`            | Alert detail with the raw events that triggered it   |
| GET    | `/api/stats`                  | Dashboard summary (counts by source / severity / rule, top IPs) |
| GET    | `/api/rules`                  | Loaded rule catalog with MITRE mappings              |
| GET    | `/api/health`                 | Liveness probe                                       |
| GET    | `/`                           | Serve the dashboard UI                               |

Interactive OpenAPI docs at `/docs` once the server is running.

---

## Notes on what this is and isn't

**This is** a working illustration of how a SIEM detection layer is
structured: normalized event ingestion, modular rules, MITRE ATT&CK
alignment, severity-tiered findings, drill-down to raw evidence.

**This is not** a production SIEM. It doesn't:
- Stream — it re-runs every rule over the full event set each time
- Scale to millions of events — SQLite is the wrong store at that volume
- Auto-block / respond — it only detects; response is an analyst's job
- Replace MaxMind GeoLite2 — the bundled IP→country table is tiny
- Tail live log files — production agents (Filebeat, Fluent Bit) handle that

Each of those is a deliberate scope choice. The rule code itself is
the same shape it would be in a production system, which is what makes
the project useful as a learning artifact.

