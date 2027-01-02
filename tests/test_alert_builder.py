"""Alert builder: cases A6, D16 (host.name) and the ATT&CK choice from D1 and D6.

Each test goes from log lines to the alert as it will be written to alerts.jsonl,
so the keys are the ECS names of the alert schema in Design.md section 5.
"""

import hashlib
import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import CREATED, DETECTIONS_DIR, IngestFn
from test_rule_brute_force_attempt import IP, RULE, failed, iso

from sluicegate.detect import RuleMeta, run_rule

AlertsFn = Callable[[list[str]], list[dict[str, Any]]]


@pytest.fixture
def alerts(db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path) -> AlertsFn:
    """Ingest log lines, run Rule 2 and return its alerts as plain dicts."""
    rule = RuleMeta(
        id=RULE,
        name="SSH brute-force attempts",
        event_severity=40,
        sql=(DETECTIONS_DIR / f"{RULE}.sql").read_text(encoding="utf-8"),
        tracking_key_col="source.ip",
    )

    def _alerts(lines: list[str]) -> list[dict[str, Any]]:
        log = tmp_path / "auth.log"
        log.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        ingest(log)
        return [a.model_dump(by_alias=True) for a in run_rule(db, rule, CREATED)]

    return _alerts


def test_d1_alert_follows_the_schema(alerts: AlertsFn) -> None:
    [alert] = alerts([failed(t) for t in (0, 11, 22, 34, 45)])

    # Design.md section 5: sha256(json.dumps([rule.id, tracking_key, event.start]))
    key = json.dumps([RULE, IP, iso(0)])
    evidence_ids = alert.pop("sluicegate.evidence_event_ids")
    assert len(set(evidence_ids)) == 5
    assert alert == {
        "schema_version": "1.0",
        "event.id": hashlib.sha256(key.encode()).hexdigest(),
        "event.kind": "alert",
        "event.created": CREATED,
        "event.severity": 40,
        "sluicegate.severity": "medium",
        "rule.id": RULE,
        "rule.name": "SSH brute-force attempts",
        "threat.technique.id": ["T1110.001"],
        "sluicegate.tracking_key": IP,
        "source.ip": IP,
        "related.ip": [IP],
        "host.name": "LabSZ",
        "related.hosts": ["LabSZ"],
        "event.start": iso(0),
        "event.end": iso(45),
        "sluicegate.failure_count": 5,
        "sluicegate.users_tried": ["root"],
        "sluicegate.users_tried_count": 1,
        "sluicegate.evidence_event_count": 5,
        "sluicegate.success": None,
        "sluicegate.enrichment": {},
    }


def test_two_users_are_password_spraying(alerts: AlertsFn) -> None:
    users = ("root", "admin", "root", "admin", "root")
    [alert] = alerts([failed(t * 10, user=u) for t, u in enumerate(users)])

    assert alert["threat.technique.id"] == ["T1110.003"]


def test_a6_evidence_and_users_are_capped(
    alerts: AlertsFn, db: sqlite3.Connection
) -> None:
    users = [f"user{n % 7}" for n in range(12)]
    [alert] = alerts([failed(t * 4, user=u) for t, u in enumerate(users)])

    ids = [
        event_id
        for (event_id,) in db.execute(
            'SELECT "event.id" FROM events ORDER BY "sluicegate.log.line_number"'
        )
    ]
    assert alert["sluicegate.evidence_event_ids"] == ids[:5] + ids[-5:]
    assert alert["sluicegate.evidence_event_count"] == 12
    assert alert["sluicegate.users_tried"] == [f"user{n}" for n in range(5)]
    assert alert["sluicegate.users_tried_count"] == 7


def test_d16_two_hosts_leave_host_name_null(alerts: AlertsFn) -> None:
    hosts = ("web01", "db01", "web01", "db01", "web01")
    [alert] = alerts([failed(t * 10, host=h) for t, h in enumerate(hosts)])

    assert alert["host.name"] is None
    assert alert["related.hosts"] == ["db01", "web01"]


def test_evidence_stays_inside_its_own_episode(alerts: AlertsFn) -> None:
    waves = [range(0, 50, 10), range(400, 450, 10)]
    first, second = alerts([failed(t) for wave in waves for t in wave])

    assert first["event.id"] != second["event.id"]
    first_ids = set(first["sluicegate.evidence_event_ids"])
    assert first_ids.isdisjoint(second["sluicegate.evidence_event_ids"])


@pytest.mark.parametrize(
    ("score", "label"),
    [
        (0, "low"),
        (24, "low"),
        (25, "medium"),
        (49, "medium"),
        (50, "high"),
        (74, "high"),
        (75, "critical"),
        (100, "critical"),
    ],
)
def test_severity_label_follows_the_score(score: int, label: str) -> None:
    rule = RuleMeta(
        id="r", name="r", event_severity=score, sql="", tracking_key_col="source.ip"
    )

    assert rule.severity == label
