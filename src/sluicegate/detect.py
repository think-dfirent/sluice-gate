import hashlib
import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Literal

from sluicegate.alerts import Alert


@dataclass(frozen=True)
class RuleMeta:
    id: str
    name: str
    event_severity: int
    sql: str
    tracking_key_col: str

    @property
    def severity(self) -> Literal["low", "medium", "high", "critical"]:
        severity = self.event_severity
        if 0 <= severity <= 24:
            return "low"
        if 25 <= severity <= 49:
            return "medium"
        if 50 <= severity <= 74:
            return "high"
        return "critical"


def compute_alert_id(rule_id: str, tracking_key: str, event_start: str) -> str:
    payload = json.dumps([rule_id, tracking_key, event_start])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_alert(
    rule: RuleMeta,
    row: dict[str, Any],
    created_at: str,
) -> Alert:

    event_ids = json.loads(row["sluicegate.evidence_event_ids"])
    combined = event_ids if len(event_ids) <= 10 else event_ids[:5] + event_ids[-5:]
    users_tried = sorted(json.loads(row["sluicegate.users_tried"]))
    ips = sorted(json.loads(row["related.ip"]))
    hosts = sorted(json.loads(row["related.hosts"]))
    tracking_key = row[rule.tracking_key_col]
    event_id = compute_alert_id(rule.id, tracking_key, row["event.start"])
    threat_technique_id = ["T1110.001"] if len(users_tried) == 1 else ["T1110.003"]
    source_ip = row.get("source.ip")
    return Alert(
        event_id=event_id,
        event_created=created_at,
        event_severity=rule.event_severity,
        sluicegate_severity=rule.severity,
        rule_id=rule.id,
        rule_name=rule.name,
        threat_technique_id=threat_technique_id,
        sluicegate_tracking_key=tracking_key,
        source_ip=source_ip,
        sluicegate_evidence_event_ids=combined,
        related_ip=ips[:10],
        host_name=hosts[0] if len(hosts) == 1 else None,
        related_hosts=hosts,
        event_start=row["event.start"],
        event_end=row["event.end"],
        sluicegate_failure_count=row["sluicegate.failure_count"],
        sluicegate_users_tried=users_tried[:5],
        sluicegate_users_tried_count=len(users_tried),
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
        alerts.append(build_alert(rule, row, created_at))
    return alerts
