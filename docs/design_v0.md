# SluiceGate — Design Doc (v0)

## 1. Goal and scope

### Goal

Build a single-process, batch Python CLI pipeline that ingests a raw OpenSSH `sshd` syslog file, normalizes security-relevant authentication events into ECS rows in SQLite, runs 3 SQLite-based detections, enriches alert IOCs via `ioc_analyzer`, and writes resulting alerts to `alerts.jsonl` before exiting.

### In scope (v0)

- **Batch execution:** One input file per run, processed start-to-finish, then exit.
- **Single log source:** OpenSSH `sshd` BSD syslog format (developed and tested against Loghub `OpenSSH_2k.log` plus hand-crafted edge-case fixtures).
- **ECS normalization (ADR-001):** Persist parsed events as SQLite rows using ECS field names (`@timestamp`, `event.created`, `host.name`, `process.pid`, `user.name`, `source.ip`,
`source.port`, `event.action`, `event.outcome`, `event.original`, `log.file.path`, `tags`).
- **Detections & alert output:** 3 SQL detection rules (SQLite) writing structured alerts to `alerts.jsonl`.
- **Alert-time TI enrichment:** Enrich alert IOCs using `ioc_analyzer` with a local TTL cache. Each provider result carries a status (`ok`, `not_found`, `error`, `skipped`), and a failed lookup never blocks alert output (ADR-006, Section 6).
- **Zero silent drops:** Every non-empty input line is persisted in SQLite (either as a parsed event, a catch-all row, or a malformed/parse-failure row).

### Out of scope (v0)

- Streaming ingestion, live network listeners (syslog UDP/TCP), Kafka/Redpanda,
Vector, or ClickHouse (deferred to Stage B).
- Multi-format log ingestion (nginx, Windows Event Log, JSON).
- GeoIP enrichment.
- Web UI, dashboards, or real-time alerting daemons.
- Volume/stress testing (deferred to Stage B using Loghub-2.0; `OpenSSH_2k.log` is
kept strictly for fixtures).

### CLI usage

```
sluicegate run --input PATH --year YYYY [--tz TZ] [--db PATH] [--alerts PATH]
```

- `--input` (required): the `sshd` syslog file. Resolved to an absolute path and stored as `log.file.path`.
- `--year` (required): the year of the first line, because BSD syslog has no year (Section 2).
- `--tz` (default `UTC`): IANA timezone of the source host, e.g. `Asia/Ho_Chi_Minh`.
- `--db` (default `~/sluicegate/sluicegate.db`): must be on the WSL Linux filesystem (Section 7).
- `--alerts` (default `./alerts.jsonl`): alert output file.
- Environment: `VT_API_KEY`, `ABUSEIPDB_API_KEY` (Section 6). Exit codes: Section 7.

---

## 2. Input

### Source format and parsing conventions

Standard BSD syslog lines emitted by sshd: `<Month> <Day> <HH:MM:SS> <host.name> sshd[<process.pid>]: <message>`

- Timezone: per-source configuration setting; default UTC.
- Encoding: UTF-8 with `errors="backslashreplace"`.

Timestamp resolution: 
 delta = this line's timestamp in `active_year` − `high_water_ts`.

| **Condition on delta** | **Example (--year 2026)** | **Line @timestamp** | **active_year & high_water_ts** | **out_of_order_lines** |
| --- | --- | --- | --- | --- |
| **Normal forward** (`0` to `less than 183 days`) | `Dec 10 → Dec 11` | `active_year` (`2026-12-11`) | `active_year` unchanged; `high_water_ts` advances | Unchanged |
| **Backward rollover** (`≤ -183 days`) | `Dec 31 → Jan 01` (or `Nov 15 → Feb 01`) | `active_year + 1` (`2027-01-01`) | `active_year += 1`; `high_water_ts` advances | Unchanged |
| **Forward wraparound** (`≥ +183 days`) | `Dec 31 → Jan 01 → Dec 31` or `Jan 01 → Dec 31 → Jan 01` | `active_year - 1` (single line only: `2026-12-31` or `2025-12-31`) | **Both unchanged** | `+= 1` (+ `stderr` warning) |
| **Same-year backward** (`between -183 days and 0`) | `Mar 15 → Feb 28` or `07:00:05 → 06:59:58` | `active_year` (`2026-02-28`) | **Both unchanged** | `+= 1` (+ `stderr` warning) |

### Message families

This section decides which `sshd` message families are parsed and which go to the catch-all.

- Failure events: `Failed password`, `Failed keyboard-interactive/pam` and `Failed publickey` (for valid and invalid users).
    - The method is normalized: `keyboard-interactive/pam` → `keyboard-interactive`.
    - v0 detections count only `password` and `keyboard-interactive` failures. `Failed publickey` is parsed for context but not counted, because a rejected key is not a password-guessing signal.
    - The standalone `Invalid user` line is routed to catch-all to avoid double-counting.
- Success events: `Accepted password`, `Accepted publickey`, `Accepted keyboard-interactive`.
- `message repeated N times`: parsed once and returned as the corresponding event.
    - If the inner event is a failure or success event, parse it as that event and store N in `sluicegate.ssh.repeat_count`.
    - Otherwise, route it to `_unparsed`.
- Catch-all (not parsed): header fields + `event.original` for every other type, including `Failed none`, because it is an SSH protocol negotiation step, not a failed login attempt.
- Malformed events: broken syslog headers or non-sshd lines keep only `event.original`, tagged `_parse_failure`.

| **Family** | **Classification & tags** | **Fields populated** |
| --- | --- | --- |
| **Failure events:** `Failed password` / `Failed keyboard-interactive/pam` / `Failed publickey` (valid user & `invalid user`) | **Parse** — `event.kind="event"`, `event.category=["authentication"]`, `event.action="ssh_login"`, `event.outcome="failure"`, `event.dataset="system.auth"`, `tags=[]` or `["invalid_user"]` | `@timestamp`, `event.created`, `host.name`, `process.pid`, `user.name`, `source.ip`, `source.port`, `network.protocol`, `system.auth.ssh.method` *(non-ECS)*, `event.original` |
| **Success events:** `Accepted password` / `Accepted publickey/keyboard-interactive` | **Parse** — `event.kind="event"`, `event.category=["authentication"]`, `event.action="ssh_login"`, `event.outcome="success"`, `event.dataset="system.auth"` | `@timestamp`, `event.created`, `host.name`, `process.pid`, `user.name`, `source.ip`, `source.port`, `network.protocol`, `system.auth.ssh.method` *(non-ECS)*, `event.original` |
| **Repeated wrapper:** `message repeated N times: [ <inner> ]` | **Parse once** — inherits classification of `<inner>` (e.g., `ssh_login` failure/success, or `_unparsed` if `<inner>` is not a target event) | Same fields as the unwrapped target event + `sluicegate.ssh.repeat_count` *(non-ECS, integer `N`)*  • `event.original` |
| **Catch-all (valid `sshd`):** All other `sshd` lines (incl. `Failed none`, standalone `Invalid user`, `pam_unix`, disconnects) | **Unparsed** — `event.kind="event"`, `event.action="unknown"`, `event.outcome="unknown"`, `event.dataset="system.auth"`, `tags=["_unparsed"]` | `@timestamp`, `event.created`, `host.name`, `process.pid`, `event.original` |
| **Catch-all (malformed / non-`sshd`):** Broken syslog header or non-`sshd` process | **Parse failure** — `event.kind="event"`, `event.action="unknown"`, `event.outcome="unknown"`, `event.dataset="system.auth"`, `tags=["_parse_failure"]` | `event.created`, `event.original` |

Every row, whatever its family, also gets `event.id`, `event.kind`, `event.dataset`, `log.file.path`, `sluicegate.log.line_number` and `tags` (Section 3).

## 3. Event schema

- SQLite has only TEXT, INTEGER, REAL and BLOB types:
    - `@timestamp` and `event.created`: ISO-8601 TEXT in UTC, format `%Y-%m-%dT%H:%M:%SZ` (e.g. `2026-12-10T06:55:46Z`), no fractional seconds.
    - ISO-8601 text works with SQLite's `strftime`.
- Dotted column names need double quotes in SQL (e.g., `"source.ip"`).

| **Field** | **SQLite type** | **Nullable** | **Source** | **Present on** | **Example** | **Notes** |
| --- | --- | --- | --- | --- | --- | --- |
| `event.id` | `TEXT` | No (PK) | `sha256(json.dumps([log.file.path, sluicegate.log.line_number, event.original]))` | Every row | `a3f1c9...` (64-char hex) | ECS core field; deterministic across re-runs; enables `INSERT OR IGNORE` idempotency |
| `@timestamp` | `TEXT` | Yes | Syslog header + `--year` | Valid `sshd` rows (parsed & `_unparsed`) | `2026-12-10T06:55:46Z` | Header: parsed; ISO-8601 UTC; `NULL` on `_parse_failure` |
| `event.created` | `TEXT` | No | Pipeline clock at ingest (one value per run) | Every row | `2026-12-16T14:30:00Z` | ISO-8601 UTC, no fractional seconds |
| `event.kind` | `TEXT` | No | Pipeline constant | Every row | `event` | Constant |
| `event.dataset` | `TEXT` | No | Pipeline constant | Every row | `system.auth` | Constant |
| `event.category` | `TEXT` | Yes | Parser classification | Parsed auth rows | `["authentication"]` | JSON array stored as `TEXT`; `NULL` on catch-all |
| `event.action` | `TEXT` | No | Constant `ssh_login` on parsed auth rows | Every row | `ssh_login` | `ssh_login` on parsed auth rows; `unknown` on catch-all |
| `event.outcome` | `TEXT` | No | `Failed` / `Accepted` keyword in the message | Every row | `failure` | `success` / `failure` on parsed auth; `unknown` on catch-all |
| `host.name` | `TEXT` | Yes | regex group host_name in syslog header | Valid `sshd` rows | `LabSZ` | Header: parsed |
| `process.pid` | `INTEGER` | Yes | regex group process_id in syslog header | Valid `sshd` rows | `24237` | Header: parsed |
| `user.name` | `TEXT` | Yes | regex group username in Failed/Accepted lines | Parsed auth rows | `root` | Body: parsed |
| `source.ip` | `TEXT` | Yes | regex group source_ip in Failed/Accepted lines | Parsed auth rows | `112.95.230.3` | Body: parsed |
| `source.port` | `INTEGER` | Yes | regex group source_port in Failed/Accepted lines | Parsed auth rows | `38926` | Body: parsed (ECS `long`) |
| `network.protocol` | `TEXT` | Yes | Message body (`ssh2` → `ssh`) | Parsed auth rows | `ssh` | Normalized from `ssh2` |
| `system.auth.ssh.method` | `TEXT` | Yes | regex group method in Failed/Accepted lines | Parsed auth rows | `password` | **Non-ECS** (Elastic integration field); `password`, `publickey` or `keyboard-interactive` |
| `sluicegate.ssh.repeat_count` | `INTEGER` | Yes | Message body (`message repeated N times`) | Repeated wrapper rows only | `3` | **Non-ECS**; `NULL` on normal lines; ignored by v0 detections |
| `tags` | `TEXT` | No | Pipeline parser status | Every row | `[]` | JSON array as `TEXT`: `[]`, `["invalid_user"]`, `["_unparsed"]`, or `["_parse_failure"]` |
| `event.original` | `TEXT` | No | Verbatim input line | Every row | `Dec 10 06:55:46 LabSZ sshd[24237]: ...` | Never null; UTF-8 via `backslashreplace` |
| `log.file.path` | `TEXT` | No | `--input`, resolved to an absolute path | Every row | `/home/cuong/data/OpenSSH_2k.log` | ECS; part of `event.id`; used by the rotation guard (Section 7) |
| `sluicegate.log.line_number` | `INTEGER` | No | 1-based line counter | Every row | `1042` | **Non-ECS**; part of `event.id` |

## 4. Detections

Each rule is stored as detections-as-code (ADR-008): `detections/{rule.id}.sql` holds the SQLite query, and `detections/{rule.id}.yml` holds the metadata (name, severity, ATT&CK, FPs, fixtures). All rules use **event time** (`@timestamp`), not ingest time (`event.created`). A v0 batch run reads the whole file, so there is no lookback window yet.

### Rule 1: Successful SSH login after multiple failed attempts

`rule.id`: `ssh_brute_force_success` · Severity: critical (90) · Clock: event time (`@timestamp`)

Logic: the rule triggers when one `source.ip` has 5 or more failed SSH login attempts (`password`, `keyboard-interactive`) within a 60-second window, against one or more hosts, followed by a successful login from the same `source.ip`. Two windows are used: `failure_window` and `success_window`. Every failed attempt is tracked within `failure_window`. If a successful login happens within `success_window` after the last failed attempt, the alert is triggered. The rule groups by `source.ip`; the successful `user.name` does not need to be one of the users in the failed attempts.

`success_window` = `failure_window` = 60 s (default).

Reason: a normal user almost never types a wrong password 5 or more times in a row within 60 seconds; they either succeed after 2–3 attempts or can't type that fast.

Fields read: `event.action`, `event.outcome`, `source.ip`, `host.name`, `user.name`, `@timestamp`, `system.auth.ssh.method`

MITRE:

- If only 1 user is tried: T1110.001 Password Guessing
- Otherwise: T1110.003 Password Spraying
- T1078 Valid Accounts (the successful login)

Likely FPs: a **shared NAT / bastion IP** where a broken script fails 5+ times and a legitimate user from the same egress IP logs in within `success_window`.

Evasion:

- The attacker keeps the attempt rate low (2–3 per minute) over a long period
- Many source IPs attack one host at the same time (distributed password guessing).

TP: `203.0.113.50` fails 5 times across 5 distinct usernames within `40s` (`failure_window = 60s`), then logs in as `deploy` `15s` after the final failure (`success_window = 60s`).

```
Dec 10 07:00:00 LabSZ sshd[1001]: Failed password for invalid user admin from 203.0.113.50 port 51001 ssh2
Dec 10 07:00:10 LabSZ sshd[1002]: Failed password for invalid user ubuntu from 203.0.113.50 port 51002 ssh2
Dec 10 07:00:20 LabSZ sshd[1003]: Failed password for root from 203.0.113.50 port 51003 ssh2
Dec 10 07:00:30 LabSZ sshd[1004]: Failed password for invalid user postgres from 203.0.113.50 port 51004 ssh2
Dec 10 07:00:40 LabSZ sshd[1005]: Failed password for deploy from 203.0.113.50 port 51005 ssh2
Dec 10 07:00:55 LabSZ sshd[1006]: Accepted password for deploy from 203.0.113.50 port 51006 ssh2
```

FP: user cuong mistypes the password five times in a row and succeeds on the 6th attempt, 65 s after the last failure (outside `success_window`).

```
Dec 10 08:10:00 LabSZ sshd[1101]: Failed password for cuong from 198.51.100.12 port 44100 ssh2
Dec 10 08:10:05 LabSZ sshd[1101]: Failed password for cuong from 198.51.100.12 port 44100 ssh2
Dec 10 08:10:12 LabSZ sshd[1101]: Failed password for cuong from 198.51.100.12 port 44100 ssh2
Dec 10 08:10:19 LabSZ sshd[1101]: Failed password for cuong from 198.51.100.12 port 44100 ssh2
Dec 10 08:10:25 LabSZ sshd[1101]: Failed password for cuong from 198.51.100.12 port 44100 ssh2
Dec 10 08:11:30 LabSZ sshd[1101]: Accepted password for cuong from 198.51.100.12 port 44100 ssh2
```

Test on sample data (`OpenSSH_2k.log`): **0 alerts.** The file has only one `Accepted` line (`fztu` from `119.137.62.142` at 09:32:20), and that IP has no failures before it, so the rule correctly stays silent. The TP fixture above is the real test of this rule. Failure distribution used for the thresholds:

```
Total parsed Failed password rows: 520 (518 direct + 2 repeated)
Unique IPs: 23, Unique hosts: 1

=== Failures per IP per minute (1-min buckets) ===
   1 failures/min :   17 IP-minute buckets
   2 failures/min :    7 IP-minute buckets
   3 failures/min :    9 IP-minute buckets
   4 failures/min :    1 IP-minute buckets
   5 failures/min :    3 IP-minute buckets
   6 failures/min :    1 IP-minute buckets
  10 failures/min :    2 IP-minute buckets
  11 failures/min :    6 IP-minute buckets
  12 failures/min :    1 IP-minute buckets
  13 failures/min :    1 IP-minute buckets
  16 failures/min :    1 IP-minute buckets
  17 failures/min :    1 IP-minute buckets
  20 failures/min :    1 IP-minute buckets
  22 failures/min :    1 IP-minute buckets
  23 failures/min :    1 IP-minute buckets
  27 failures/min :    2 IP-minute buckets
  28 failures/min :    3 IP-minute buckets
  30 failures/min :    3 IP-minute buckets
  Summary -> n=61 buckets | p50=3 p90=27 p95=28 p99=30 max=30

```

### Rule 2: SSH brute-force attempts

`rule.id`: `ssh_brute_force_attempt` · Severity: medium (40) · Clock: event time (`@timestamp`)

Logic: the rule triggers when one `source.ip` has 5 or more failed SSH login attempts (`password`, `keyboard-interactive`) within a 60-second window, against one or more hosts. The rule groups by `source.ip`.

Reason: same as Rule 1. Rule 2 also fires on every Rule 1 episode; both alerts are kept on purpose (see Threshold justification & rule overlap).

Fields read: `event.action`, `event.outcome`, `source.ip`, `host.name`, `user.name`, `@timestamp`, `system.auth.ssh.method`, `tags` (`invalid_user`)

MITRE:

- If only 1 user is tried: T1110.001 Password Guessing
- Otherwise: T1110.003 Password Spraying

Likely FPs:

- Service account or cronjob using a stale password after credential rotation.
- High-traffic jumphost/bastion

Evasion:

- The attacker keeps the attempt rate low (2–3 per minute) over a long period (low-and-slow guessing)
- Distributed guessing attempts from many IPs (horizontal password spraying).

TP: `203.0.113.99` sends 5 failed password attempts targeting `root` on `LabSZ` within `45s`, with no successful login.

```
Dec 10 09:00:00 LabSZ sshd[2001]: Failed password for root from 203.0.113.99 port 60101 ssh2
Dec 10 09:00:11 LabSZ sshd[2002]: Failed password for root from 203.0.113.99 port 60102 ssh2
Dec 10 09:00:22 LabSZ sshd[2003]: Failed password for root from 203.0.113.99 port 60103 ssh2
Dec 10 09:00:34 LabSZ sshd[2004]: Failed password for root from 203.0.113.99 port 60104 ssh2
Dec 10 09:00:45 LabSZ sshd[2005]: Failed password for root from 203.0.113.99 port 60105 ssh2
```

FP: 5 failed password attempts hit `LabSZ` over `65s` (`09:10:00` to `09:11:05`), interleaved with duplicate `pam_unix(sshd:auth)` lines. 

```
Dec 10 09:10:00 LabSZ sshd[2101]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.25 user=deploy
Dec 10 09:10:00 LabSZ sshd[2101]: Failed password for deploy from 198.51.100.25 port 33001 ssh2
Dec 10 09:10:20 LabSZ sshd[2102]: Failed password for deploy from 198.51.100.25 port 33002 ssh2
Dec 10 09:10:40 LabSZ sshd[2103]: Failed password for deploy from 198.51.100.25 port 33003 ssh2
Dec 10 09:10:55 LabSZ sshd[2104]: Failed password for deploy from 198.51.100.25 port 33004 ssh2
Dec 10 09:11:05 LabSZ sshd[2105]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.25 user=deploy
Dec 10 09:11:05 LabSZ sshd[2105]: Failed password for deploy from 198.51.100.25 port 33005 ssh2
```

Test on sample data (`OpenSSH_2k.log`):

```
=== Rule 2 episodes (>=5 / 60s per IP, 300s inactivity gap): 10 alerts ===
  2026-12-10T07:27:52Z -> 2026-12-10T07:28:51Z  ip=112.95.230.3     fails= 26  users= 3  T1110.003
  2026-12-10T07:34:00Z -> 2026-12-10T07:34:23Z  ip=123.235.32.19    fails=  5  users= 1  T1110.001
  2026-12-10T08:24:35Z -> 2026-12-10T08:26:24Z  ip=5.188.10.180     fails= 18  users= 7  T1110.003
  2026-12-10T09:09:42Z -> 2026-12-10T09:12:59Z  ip=185.190.58.151   fails= 13  users= 2  T1110.003
  2026-12-10T09:11:21Z -> 2026-12-10T09:12:44Z  ip=103.99.0.122     fails= 30  users=19  T1110.003
  2026-12-10T09:12:48Z -> 2026-12-10T09:20:02Z  ip=187.141.143.180  fails= 80  users=28  T1110.003
  2026-12-10T10:04:54Z -> 2026-12-10T10:05:22Z  ip=60.2.12.12       fails=  5  users= 1  T1110.001
  2026-12-10T10:14:01Z -> 2026-12-10T10:14:13Z  ip=119.4.203.64     fails=  6  users= 1  T1110.001
  2026-12-10T10:54:29Z -> 2026-12-10T11:04:43Z  ip=183.62.140.253   fails=286  users=10  T1110.003
  2026-12-10T11:03:39Z -> 2026-12-10T11:04:45Z  ip=103.99.0.122     fails= 16  users=12  T1110.003
```

### Rule 3: Distributed SSH brute-force attempts from many IPs

`rule.id`: `ssh_distributed_brute_force` · Severity: low (20) · Clock: event time (`@timestamp`)

Logic: the rule triggers when one host receives 10 or more failed SSH login attempts (`password`, `keyboard-interactive`) within a 60-second window from 3 or more distinct IPs. The rule groups by `host.name`. To avoid overlap with Rule 2, every IP must stay under Rule 2's threshold (`max_per_ip < 5`).

Reason: an attacker can spread a brute-force attack across many IPs so that each one stays under Rule 2's per-`source.ip` threshold.

Fields read: `event.action`, `event.outcome`, `source.ip`, `host.name`, `user.name`, `@timestamp`, `system.auth.ssh.method`, `tags` (`invalid_user`)

MITRE:

- If only 1 user is tried: T1110.001 Password Guessing
- Otherwise: T1110.003 Password Spraying

Likely FPs:

- High-traffic jumphost/bastion
- The rule can be noisy; after fine-tuning it can be raised to medium severity.

Evasion:

- 10 or more failed login attempts from a single IP (covered by rule 2).

TP: 3 distinct IPs (`203.0.113.10`, `203.0.113.11`, `203.0.113.12`) send **10 failed password attempts** targeting `root` on `LabSZ` within `40s` (`failure_window = 60s`). Each individual IP stays at 3–4 attempts.

```
Dec 10 10:00:00 LabSZ sshd[3001]: Failed password for root from 203.0.113.10 port 52001 ssh2
Dec 10 10:00:04 LabSZ sshd[3002]: Failed password for root from 203.0.113.11 port 52002 ssh2
Dec 10 10:00:08 LabSZ sshd[3003]: Failed password for root from 203.0.113.12 port 52003 ssh2
Dec 10 10:00:12 LabSZ sshd[3004]: Failed password for root from 203.0.113.10 port 52004 ssh2
Dec 10 10:00:16 LabSZ sshd[3005]: Failed password for root from 203.0.113.11 port 52005 ssh2
Dec 10 10:00:20 LabSZ sshd[3006]: Failed password for root from 203.0.113.12 port 52006 ssh2
Dec 10 10:00:24 LabSZ sshd[3007]: Failed password for root from 203.0.113.10 port 52007 ssh2
Dec 10 10:00:28 LabSZ sshd[3008]: Failed password for root from 203.0.113.11 port 52008 ssh2
Dec 10 10:00:36 LabSZ sshd[3009]: Failed password for root from 203.0.113.10 port 52009 ssh2
Dec 10 10:00:40 LabSZ sshd[3010]: Failed password for root from 203.0.113.12 port 52010 ssh2
```

FP: `198.51.100.77` sends 10 failed password attempts to `LabSZ` inside `45s`. Hits the 10-failure count and `60s` window, but has only `1` distinct `source.ip`.

```
Dec 10 10:10:00 LabSZ sshd[3101]: Failed password for root from 198.51.100.77 port 61001 ssh2
Dec 10 10:10:05 LabSZ sshd[3102]: Failed password for root from 198.51.100.77 port 61002 ssh2
Dec 10 10:10:10 LabSZ sshd[3103]: Failed password for root from 198.51.100.77 port 61003 ssh2
Dec 10 10:10:15 LabSZ sshd[3104]: Failed password for root from 198.51.100.77 port 61004 ssh2
Dec 10 10:10:20 LabSZ sshd[3105]: Failed password for root from 198.51.100.77 port 61005 ssh2
Dec 10 10:10:25 LabSZ sshd[3106]: Failed password for root from 198.51.100.77 port 61006 ssh2
Dec 10 10:10:30 LabSZ sshd[3107]: Failed password for root from 198.51.100.77 port 61007 ssh2
Dec 10 10:10:35 LabSZ sshd[3108]: Failed password for root from 198.51.100.77 port 61008 ssh2
Dec 10 10:10:40 LabSZ sshd[3109]: Failed password for root from 198.51.100.77 port 61009 ssh2
Dec 10 10:10:45 LabSZ sshd[3110]: Failed password for root from 198.51.100.77 port 61010 ssh2
```

Test on sample data (`OpenSSH_2k.log`):

```
=== Rule 3 episodes (>=10 / 60s, >=3 IPs, 300s inactivity gap) ===
  Unconstrained (>=3 IPs): 2 alerts
    2026-12-10T09:11:03Z -> 2026-12-10T09:20:02Z  host=LabSZ  fails=121  ips=4  T1110.003
    2026-12-10T10:54:29Z -> 2026-12-10T11:04:45Z  host=LabSZ  fails=304  ips=4  T1110.003
  max_per_ip < 5 (disjoint from Rule 2): 0 alerts
```

### Threshold justification & rule overlap

#### Threshold basis (`OpenSSH_2k.log`, N = 520 `Failed password` rows: 518 direct + 2 `message repeated`, 23 unique IPs, 1 host)

- p50 = 3, while the loud tail (p90 = 27, p95 = 28, p99 = 30) justifies a threshold of 5: it sits above p50 without missing bot activity.
    - The distribution is bimodal: low-rate probes sit at `1–4` failures/min (`~56%` of buckets, dropping to `1` bucket at `4`), while automated bursts cluster at `10–30` failures/min (`~38%` of buckets).
- **Caveat — `OpenSSH_2k.log` cannot measure false-positive rates:** `LabSZ` is an internet-facing, honeypot-like host where nearly every authentication failure is automated hostile traffic. These numbers characterize **attacker behavior**, not legitimate user behavior. Measuring true false-positive rates remains an **open item** to be validated against the benign baseline from **ADR-002** (local lab VM `auth.log`).
- To keep the rules separate:
    - Rule 3 fires only when `host.name` receives ≥10 failures in 60 s across ≥3 distinct IPs and `max_per_ip < 5`.
    - Running rule 3 on `OpenSSH_2k.log` produced no alert. This shows that the sample contains no distributed low-per-IP attack.
- Rule 1 and Rule 2 overlap on purpose: every Rule 1 episode also matches Rule 2, so one attack produces a critical alert and a medium alert. Both are kept because they differ in severity, and the earlier medium alert gives an analyst a chance to block the IP before a login succeeds.
- `Failed keyboard-interactive/pam` and `Failed publickey` do not occur in `OpenSSH_2k.log`, so adding them to the parser does not change the numbers above.

#### Episode aggregation & deduplication (feeding into Section 5)

Instant-trigger alerts undersell sustained attacks: the failure count stays at 5 even when the attack is much bigger. Solution:

- Enforce `episode_gap = 300s`: once a rule triggers, the episode stays open and absorbs subsequent failures for the same key until a silent gap of ≥300s.
- Each alert describes the full episode:
`event.start`, `event.end` (ISO-8601 UTC `Z`), `sluicegate.failure_count`, `sluicegate.users_tried`,
`related.ip`, `related.hosts`, and linked `sluicegate.evidence_event_ids` (see Section 5).
- **Same-IP repeat waves (e.g., `187.141.143.180`):** Continuous failures with
no `> 300s` pause collapse into **1 alert**; two waves separated by `> 300s`
emit **2 distinct alerts**.
- **Deterministic alert `event.id`, like the event schema's `event.id`:** `sha256(json.dumps([rule.id, sluicegate.tracking_key, event.start]))`, making `alerts.jsonl` idempotent across re-runs.

<aside>
💡

Deferred to Phase 2: alert lifecycle

In v0 (single-file batch), the alert lifecycle choice does not arise.

In Stage B / Phase 2: emit on open and update until close. Fire as soon as the 5th failure hits, then keep extending the alert.

Alternative: a suppression time equal to episode_gap per IP/host.

Elastic and Logsign use suppression windows, while Stellar uses the episode approach, updating the alert over time.

</aside>

## 5. Alert schema

| Field | JSON type | Nullable | Source | Example | Notes |
| --- | --- | --- | --- | --- | --- |
| `schema_version` | `string` | No | Pipeline constant | `"1.0"` | **Non-ECS**; allows backward-compatible contract evolution |
| `event.id` | `string` | No | `sha256(json.dumps([rule.id, sluicegate.tracking_key, event.start]))` | `"9b74c989..."` | ECS |
| `event.kind` | `string` | No | Pipeline constant | `"alert"` | Core ECS |
| `event.created` | `string` | No | Pipeline clock at emit | `"2026-12-17T03:30:00Z"` | Core ECS; ISO-8601 UTC (`Z`) |
| `event.severity` | `integer` | No | Rule mapping | `90` | Core ECS (`long`) |
| `sluicegate.severity` | `string` | No | Rule definition | `"critical"` | **Non-ECS** (0–24: low, 25–49: medium, 50–74: high, 75–100: critical)
v0 rules: 90 critical (Rule 1) / 40 medium (Rule 2) / 20 low (Rule 3) |
| `rule.id` | `string` | No | Rule definition | `"ssh_brute_force_success"` | ECS `keyword` |
| `rule.name` | `string` | No | Rule definition | `"Successful SSH login after multiple failed attempts"` | ECS `keyword` |
| `threat.technique.id` | `array[string]` | No | Rule MITRE logic | `["T1110.003", "T1078"]` | ECS `keyword` array (`T1078` appended on Rule 1 success) |
| `sluicegate.tracking_key` | `string` | No | SQL `PARTITION BY` value | `"203.0.113.50"` | **Non-ECS**; `source.ip` for Rules 1–2, `host.name` for Rule 3 |
| `source.ip` | `string` | Yes | SQL episode key | `"203.0.113.50"` | Core ECS; set on Rules 1–2, `null` on Rule 3 |
| `related.ip` | `array[string]` | No | Distinct episode IPs (capped) | `["203.0.113.10", "203.0.113.11"]` | **ECS**; first 10 sorted ascending |
| `host.name` | `string` | Yes | SQL episode key on Rule 3 | `"LabSZ"` | Core ECS; set when the episode involves exactly one host (always on Rule 3), otherwise `null` |
| `related.hosts` | `array[string]` | No | Distinct episode hosts | `["LabSZ"]` | **ECS**; sorted ascending |
| `event.start` | `string` | No | `MIN("@timestamp")` of episode | `"2026-12-10T07:00:00Z"` | ECS: ISO-8601 UTC (`Z`) |
| `event.end` | `string` | No | `MAX("@timestamp")` of episode | `"2026-12-10T07:04:12Z"` | ECS: ISO-8601 UTC (`Z`) |
| `sluicegate.failure_count` | `integer` | No | Total episode failures | `286` | **Non-ECS**; full episode count. |
| `sluicegate.users_tried` | `array[string]` | No | Distinct episode users (capped) | `["admin", "backup", "deploy", "guest", "oracle"]` | **Non-ECS**; first 5 sorted alphabetically ascending |
| `sluicegate.users_tried_count` | `integer` | No | `COUNT(DISTINCT user.name)` | `28` | **Non-ECS**; full distinct count (drives `T1110.001` vs. `T1110.003` and `(+N more)`) |
| `sluicegate.evidence_event_ids` | `array[string]` | No | Linked SQLite `event.id`s (capped) | `["a3f1c9...", "..."]` | **Non-ECS**; first 5 + last 5 |
| `sluicegate.evidence_event_count` | `integer` | No | Total linked events in episode | `286` | **Non-ECS**; includes the success event for Rule 1 |
| `sluicegate.success` | `object` | Yes | Rule 1 triggering success row | `{"@timestamp": "2026-12-10T07:00:55Z", "user.name": "deploy", "host.name": "LabSZ", "event.id": "f82a10..."}` | **Non-ECS**; `null` for Rules 2 and 3 |
| `sluicegate.enrichment` | `object` | No | Section 6 enricher (`ioc_analyzer` clients) | `{"virustotal": {"status": "ok", ...}, "abuseipdb": {"status": "not_found", ...}}` | **Non-ECS**; one block per provider (see Section 6); `{}` until Week 4 enrichment is built |

### CLI display example

```
[T1110.003, T1078] CRITICAL ssh_brute_force_success: 203.0.113.50 -> LabSZ (5 failures)
  event.id:     9b74c989...
  users_tried:  admin, deploy, postgres, root, ubuntu
  episode:      2026-12-10T07:00:00Z .. 2026-12-10T07:00:40Z
  success:      2026-12-10T07:00:55Z user=deploy host=LabSZ

[T1110.003] MEDIUM ssh_brute_force_attempt: 112.95.230.3 -> LabSZ (26 failures)
  event.id:     4e12a0f1...
  users_tried:  pgadmin, root, utsims
  episode:      2026-12-10T07:27:52Z .. 2026-12-10T07:28:51Z 

Processed 36 lines (1 _parse_failure, 10 _unparsed, 0 empty) -> 2 alerts
```

### Design decisions

- **`event.id`:** `sha256(json.dumps([rule.id, sluicegate.tracking_key, event.start]))` :
    - Why these fields: they keep each alert unique and stable for the same incident.
        - `rule.id`: separates different rules firing on the same attacker at the same time.
        - `sluicegate.tracking_key`: the value of the entity the detection rule groups by in SQL.
            - For example, `source.ip` in Rules 1 and 2, and `host.name` in Rule 3.
        - `event.start`: separates distinct attack episodes.
    - Known gap: in out-of-order streaming, logs with earlier timestamps can be ingested after the alert has fired, which would change `event.start`. We must decide whether to keep the dedupe key frozen or update it (deferred to Stage B).
- Evidence size: `sluicegate.evidence_event_ids` is capped at the first 5 + last 5 event IDs (when there are that many), plus `sluicegate.evidence_event_count`. The AI's read-only MCP tool can query SQLite/ClickHouse for the rest.
- Re-run behavior: merge new alerts into the existing `alerts.jsonl`, skip `event.id`s that already exist, and write the result atomically (Section 7). Existing alerts are never removed, because they must be kept for investigation, auditing and compliance.
- `sluicegate.users_tried` is the first 5 users in ascending alphabetical order, plus `sluicegate.users_tried_count`. "+N more" = `users_tried_count − len(users_tried)`.

## 6. Enrichment

### Scope

- Only `source.ip` is enriched, and only on Rule 1 and Rule 2 alerts. Rule 3 alerts are not enriched in v0 because one episode can involve many IPs; each provider block gets `status: "skipped"` with `skip_reason: "rule_not_enriched"`.
- Non-public IPs (private RFC 1918, loopback, link-local, CGNAT `100.64.0.0/10`, reserved and documentation ranges) are skipped and no request is sent: `skip_reason: "non_public_ip"`. Python's `ipaddress.ip_address(ip).is_global` covers all of these.
    - Side effect: the TP fixtures use documentation IPs (`203.0.113.x`), so they are always skipped. Enrichment tests must use a public IP such as `187.141.143.180`.

### When it runs

- Right after detection, once per alert, before the alert is written to `alerts.jsonl`.
- Not on every event: free-tier rate limits, added latency, and most events never become alerts.

### Providers and limits (checked 17 Dec 2026)

- **VirusTotal Public API v3:** 4 requests/min, 500/day. Must not be used in commercial products or services (fine for this portfolio project; state it in the README).
- **AbuseIPDB free plan:** 1,000 checks/day. No per-minute pacing needed at v0 volume.
- API keys come from the environment (`VT_API_KEY`, `ABUSEIPDB_API_KEY`), never from the repo. If a key is not set, that provider is skipped with `skip_reason: "no_api_key"` and no request is sent.

### Request flow (per provider)

1. Collect the distinct `source.ip` values from this run's alerts, so each IP is looked up at most once per provider per run.
2. Skip check: rule 3, non-public IP, or missing key → `skipped`.
3. Cache check: an unexpired `ioc_cache` row → use it, `cached = true`.
4. Otherwise call the provider. VirusTotal calls are paced to 1 request every 15.5 s.
5. On the first `429`, trip a circuit breaker: make no more calls to that provider for the rest of the run, and mark the remaining lookups `error` / `rate_limited`. With pacing in place, a 429 almost always means the daily quota is used up.
6. Write `ok` and `not_found` results to `ioc_cache`. Never cache errors.

### Status per provider

- `ok`: HTTP 200 and the provider has data on the IP, even with zero detections.
    - VirusTotal: `last_analysis_date` is present.
    - AbuseIPDB: `totalReports > 0`.
- `not_found`: HTTP 200 but the provider has no data (VirusTotal: no `last_analysis_date`; AbuseIPDB: `totalReports == 0`). HTTP 404 also maps here; it is kept for hash enrichment later.
- `error`: the lookup failed. `error_reason` is one of `rate_limited` (429), `auth` (401/403: key invalid or not allowed), `timeout`, `server_error` (5xx), `bad_request` (400/422; this means a bug in IP validation, so log it loudly).
- `skipped`: no request was sent. `skip_reason` is one of `non_public_ip`, `rule_not_enriched`, `no_api_key`.

<aside>
⚠️

**Evidence rule:** only `ok` is evidence. `not_found`, `error` and `skipped` mean **unknown**: none of them may lower severity or support a benign verdict. An `ok` with zero detections is weak evidence, not proof that the IP is benign.

</aside>

### Cache (`ioc_cache`)

- Ownership: SluiceGate owns `ioc_cache`; `ioc_analyzer` stays a stateless client.
- Primary key: `(indicator, source)`, e.g. `("187.141.143.180", "virustotal")` and `("187.141.143.180", "abuseipdb")`.
- Columns: `indicator TEXT`, `source TEXT`, `status TEXT`, `payload_json TEXT`, `fetched_at TEXT`, `expires_at TEXT` (timestamps in ISO-8601 UTC `Z`).
- TTL policy:
    - **Flagged** `ok` (VirusTotal `malicious + suspicious ≥ 1`, or AbuseIPDB `totalReports ≥ 1`): **7 days**. Attacker infrastructure is often reused for days to weeks, but IPs (especially cloud/VPS) get reassigned, so 7 days is the cap.
    - Unflagged `ok` and `not_found`: **1 day**. An IP that is clean today can be a rented attacker VPS tomorrow.
    - `error`: not cached.
    - "Flagged" only selects the TTL. It is not a verdict.
- Enrichment reflects reputation as of `fetched_at`, not as of the event time. This matters when replaying old logs such as Loghub.

### Alert block

`sluicegate.enrichment` holds one object per provider: `{"virustotal": {...}, "abuseipdb": {...}}`.

| Field | JSON type | Nullable | Source | Example |
| --- | --- | --- | --- | --- |
| `sluicegate.enrichment.{provider}.status` | `string` | No | Enricher | `"ok"` / `"not_found"` / `"error"` / `"skipped"` |
| `sluicegate.enrichment.{provider}.fetched_at` | `string` | Yes | Enricher clock or cache row | `"2026-12-17T05:30:00Z"` (`null` if `skipped` or `error`) |
| `sluicegate.enrichment.{provider}.cached` | `boolean` | No | `ioc_cache` lookup | `true` / `false` (`false` if `skipped` or `error`) |
| `sluicegate.enrichment.{provider}.skip_reason` | `string` | Yes | Skip check | `"non_public_ip"` / `"rule_not_enriched"` / `"no_api_key"` |
| `sluicegate.enrichment.{provider}.error_reason` | `string` | Yes | HTTP status or exception | `"rate_limited"` / `"auth"` / `"timeout"` / `"server_error"` / `"bad_request"` |
| `sluicegate.enrichment.virustotal.malicious` | `integer` | Yes | VT `last_analysis_stats.malicious` | `12` |
| `sluicegate.enrichment.virustotal.suspicious` | `integer` | Yes | VT `last_analysis_stats.suspicious` | `2` |
| `sluicegate.enrichment.virustotal.engines_total` | `integer` | Yes | Sum of VT `last_analysis_stats` values | `92` |
| `sluicegate.enrichment.virustotal.last_analysis_date` | `string` | Yes | VT `last_analysis_date` (Unix time → ISO-8601) | `"2026-12-15T11:02:00Z"` |
| `sluicegate.enrichment.virustotal.asn` | `integer` | Yes | VT `asn` | `4134` |
| `sluicegate.enrichment.virustotal.as_owner` | `string` | Yes | VT `as_owner` | `"Chinanet"` |
| `sluicegate.enrichment.virustotal.country` | `string` | Yes | VT `country` | `"CN"` |
| `sluicegate.enrichment.abuseipdb.confidence_score` | `integer` | Yes | AbuseIPDB `abuseConfidenceScore` | `100` |
| `sluicegate.enrichment.abuseipdb.total_reports` | `integer` | Yes | AbuseIPDB `totalReports` | `842` |
| `sluicegate.enrichment.abuseipdb.isp` | `string` | Yes | AbuseIPDB `isp` | `"China Telecom"` |
| `sluicegate.enrichment.abuseipdb.usage_type` | `string` | Yes | AbuseIPDB `usageType` | `"Data Center/Web Hosting/Transit"` |
| `sluicegate.enrichment.abuseipdb.hostnames` | `array[string]` | Yes | AbuseIPDB `hostnames` | `["customer-187-141-143-180-sta.uninet-ide.com.mx"]` |
| `sluicegate.enrichment.abuseipdb.last_reported_at` | `string` | Yes | AbuseIPDB `lastReportedAt` | `"2026-12-17T08:15:00Z"` |
| `sluicegate.enrichment.abuseipdb.top_categories` | `array[object]` | Yes | AbuseIPDB `reports[].categories` (needs `verbose`; category IDs mapped to names locally; top 5) | `[{"name": "Port Scan", "count": 31}, {"name": "Hacking", "count": 15}]` |

### Tests (fake client, fake clock)

- **Hit + cache:** the fake returns flagged VirusTotal and AbuseIPDB payloads for `187.141.143.180`.
    - First call: `status == "ok"`, fields populated, `cached == False`, an `ioc_cache` row exists with `expires_at == fetched_at + 7 days`.
    - Second call, same IP: `cached == True`, `fake_client.call_count == 1`.
    - Advance the fake clock by 7 days + 1 s: the next call fetches again, `call_count == 2`.
- **Miss:** the fake returns 200 with no data. Assert `status == "not_found"` and `expires_at == fetched_at + 1 day`.
- **Error:** the fake raises `TimeoutError`, or returns 429 or 503. Assert `status == "error"` with the matching `error_reason`, nothing is written to `ioc_cache`, and the alert is still written to `alerts.jsonl` without a crash.
    - Circuit breaker: after a 429, the next IP makes no call to that provider (`call_count` unchanged).
- **Partial:** VirusTotal `ok`, AbuseIPDB `error`. Each provider keeps its own status, and the alert is written with both blocks.
- **Skipped:**
    - `10.0.0.5` and `127.0.0.1` → `skip_reason == "non_public_ip"`, `call_count == 0`.
    - A Rule 3 alert → `skip_reason == "rule_not_enriched"`.
    - Key not set → `skip_reason == "no_api_key"`, `call_count == 0`.

## 7. Failure cases

### Bad input

- **File missing, unreadable, or a directory:** fail fast. Print a one-line error to `stderr` and exit `2`.
- **Empty file:** print a warning to `stderr` and exit `0`. The summary shows `0 lines`, so a silent source stays visible.
- **Wrong source file** (more than 50% of lines tagged `_parse_failure`, e.g. an nginx log): print a warning to `stderr` and exit `1`. Exit 0 here would hide a detection gap from any scheduler or CI job.

### Concurrent runs and DB locks

- **Run lock:** at CLI startup, open `sluicegate.lock` next to `sluicegate.db` and take a non-blocking exclusive lock (`fcntl.flock` with `LOCK_EX | LOCK_NB`; Linux/WSL only). If the lock is held, exit `1` with `"another run in progress"`.
- **DB locked by another tool** (e.g. DB Browser with an uncommitted write): `sqlite3.OperationalError: database is locked`.
    - Set `PRAGMA journal_mode = WAL` and `PRAGMA busy_timeout = 5000`. If the lock has not cleared after 5 s, exit `1`.
- **DB location:** keep `sluicegate.db` on the WSL Linux filesystem (e.g. `~/sluicegate/`), never under `/mnt/c/...`. WAL's `-shm` file needs POSIX shared memory and byte-range locks, which the Windows bridge (9P/DrvFs) does not implement reliably. The result can be `disk I/O error`, false locks, or a corrupted database.

### Enrichment API down

Degrade gracefully: enrichment never blocks detection or alert output (statuses in Section 6).

- Timeout: 10 s per request.
- Retry once, after about 2 s, and only on a timeout or 5xx.
- Never retry 429, 401/403 or 400.

### Interrupted ingest

- **Ctrl-C** (`SIGINT`): roll back the active batch, release the run lock, skip detection and output, and exit `130`.
- **Disk full or SQLite I/O error** during ingest: roll back the active batch and exit `1`.
- Earlier batches stay committed. A re-run finishes the ingest safely, because `INSERT OR IGNORE` skips rows that already exist.

### Crash while writing `alerts.jsonl`

- Causes: `SIGKILL`, power loss, or disk full during output.
- Atomic write: read the existing alerts, merge in the new ones (skip existing `event.id`s), write everything to `alerts.jsonl.tmp`, call `os.fsync(fh.fileno())`, then `os.replace()` the temp file over `alerts.jsonl`.
    - A crash before the replace leaves the old `alerts.jsonl` untouched. A half-written line cannot happen.
    - `fsync` before the replace means a power loss cannot leave an empty file.
- At startup, delete any leftover `alerts.jsonl.tmp`.
- Any alert lost in a crash comes back on the re-run, because detections recompute from SQLite.

### Log rotation

- **Known gap:** the event `event.id` is `sha256(json.dumps([log.file.path, sluicegate.log.line_number, event.original]))`. If `auth.log` is rotated to `auth.log.1` and ingested again, `log.file.path` changes, so every event gets a new ID and is stored twice.
    - Alert IDs (`sha256([rule.id, sluicegate.tracking_key, event.start])`) still dedupe, but `sluicegate.failure_count` doubles, so a threshold of 5 can fire on only 3 real failures.
- **v0 guard:** an `ingested_files` table stores `log.file.path` and a hash of each file's first line.
    - Same hash, same `log.file.path` → allowed (re-run, or the file has grown; idempotent).
    - Same hash, different `log.file.path` → refuse with a warning and exit `2`.
- Stage B: Vector's file source checkpoints read positions and fingerprints files (by default a checksum of the first lines). Check the current docs in B3.

### Exit codes

| Code | Meaning | Triggered by |
| --- | --- | --- |
| `0` | OK (including graceful degradation) | Normal completion with or without alerts; partial or full enrichment outage (`status = "error"`); empty input file (warning); individual malformed lines stored as `_parse_failure`. |
| `1` | Runtime or storage failure | Another run holds `sluicegate.lock`; `database is locked` after the 5 s `busy_timeout`; disk full or SQLite I/O error; failure writing `alerts.jsonl`; more than 50% `_parse_failure` lines. |
| `2` | Bad input or CLI usage | Invalid flags or arguments; missing, unreadable or directory input; rotated copy of an already-ingested file. |
| `130` | Interrupted by the operator | Ctrl-C (`SIGINT` / `KeyboardInterrupt`), after rolling back the active batch and releasing `sluicegate.lock`. |

## 8. Open items

- **Alert lifecycle** (update an open episode vs suppression window): Stage B / Phase 2 (Section 4 callout).
- **Out-of-order events** can change `event.start` and therefore the alert `event.id`: freeze or update the key, decide in Stage B (Section 5).
- **False-positive rates** for all three rules: measure against the benign lab baseline (ADR-002). Loghub only shows attacker behavior (Section 4).
- **Rule 3 enrichment:** v0 skips it; later, enrich the top N IPs of an episode (Section 6).
- **`ioc_cache` and alerts move from SQLite to Postgres** (ADR-006, ADR-007) when the storage stage arrives.
- **Sigma equivalents:** Rules 2 and 3 map to Sigma count rules; Rule 1's fail-then-success sequence needs Sigma correlation rules. Revisit in April with the pySigma backend check.
- **Kill chain stage per rule** (proposed, not yet an ADR).