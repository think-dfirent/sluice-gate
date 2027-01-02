import hashlib
import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Literal

from sluicegate.alerts import Alert

FETCH_EPISODE_QUERY = """
SELECT 
    "event.id",
    "user.name",
    "host.name",
    "source.ip"
FROM events 
    WHERE "@timestamp" BETWEEN ? AND ?
    AND "source.ip" = ?
    AND "event.outcome" = 'failure'
    AND "system.auth.ssh.method" IN ('password', 'keyboard-interactive')
    AND "event.action" = 'ssh_login'
ORDER BY "@timestamp", "log.file.path", "sluicegate.log.line_number"
"""


@dataclass(frozen=True)
class RuleMeta:
    id: str
    name: str
    event_severity: int
    sluicegate_severity: Literal["low", "medium", "high", "critical"]
    sql: str
    tracking_key_col: str


@dataclass(frozen=True)
class EpisodeEvidence:
    event_ids: list[str]  # sluicegate.evidence_event_ids
    users_tried: list[str]  # sluicegate.users_tried
    hosts: list[str]  # related.hosts
    ips: list[str]  # related.ip


def compute_alert_id(rule_id: str, tracking_key: str, event_start: str) -> str:
    payload = json.dumps([rule_id, tracking_key, event_start])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def fetch_episode_evidence(
    conn: sqlite3.Connection,
    source_ip: str,
    event_start: str,
    event_end: str,
) -> EpisodeEvidence:

    rows = conn.execute(
        FETCH_EPISODE_QUERY, (event_start, event_end, source_ip)
    ).fetchall()
    event_ids: list[str] = []
    users: set[str] = set()
    hosts: set[str] = set()
    ips: set[str] = set()
    for event_id, user, host, ip in rows:
        event_ids.append(event_id)
        if user is not None:
            users.add(user)
        if host is not None:
            hosts.add(host)
        if ip is not None:
            ips.add(ip)
    return EpisodeEvidence(
        event_ids=event_ids,
        users_tried=sorted(users),
        hosts=sorted(hosts),
        ips=sorted(ips),
    )


def build_alert(
    rule: RuleMeta,
    row: dict[str, Any],
    evidence: EpisodeEvidence,
    created_at: str,
) -> Alert:

    event_ids = evidence.event_ids
    combined = event_ids if len(event_ids) <= 10 else event_ids[:5] + event_ids[-5:]
    users_tried = evidence.users_tried[:5]
    ips = evidence.ips[:10]
    tracking_key = row[rule.tracking_key_col]
    event_id = compute_alert_id(rule.id, tracking_key, row["event_start"])
    threat_technique_id = ["T1110.001"] if len(users_tried) == 1 else ["T1110.003"]
    source_ip = row["source_ip"] if row["source_ip"] is not None else None
    return Alert(
        event_id=event_id,
        event_created=created_at,
        event_severity=rule.event_severity,
        sluicegate_severity=rule.sluicegate_severity,
        rule_id=rule.id,
        rule_name=rule.name,
        threat_technique_id=threat_technique_id,
        sluicegate_tracking_key=tracking_key,
        source_ip=source_ip,
        sluicegate_evidence_event_ids=combined,
        related_ip=ips,
        host_name=evidence.hosts[0] if len(evidence.hosts) == 1 else None,
        related_hosts=evidence.hosts,
        event_start=row["event.start"],
        event_end=row["event.end"],
        sluicegate_failure_count=row["sluicegate.failure_count"],
        sluicegate_users_tried=users_tried,
        sluicegate_users_tried_count=len(evidence.users_tried),
        sluicegate_evidence_event_count=row["sluicegate.evidence_event_count"],
    )


def run_rule(
    conn: sqlite3.Connection,
    rule: RuleMeta,
    created_at: str,
) -> list[Alert]:
    cursor = conn.execute(rule.sql)
    cols = [d[0] for d in cursor.description]
    rows = [dict(zip(cols, row)) for row in cursor.fetchall()]
    alerts: list[Alert] = []
    for row in rows:
        evidence = fetch_episode_evidence(
            conn, row["source.ip"], row["event.start"], row["event.end"]
        )
        alerts.append(build_alert(rule, row, evidence, created_at))
    return alerts
