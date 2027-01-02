"""Rule 1 (ssh_brute_force_success): cases D6-D10, D14, D18-D20 and the count from A1.

D6-D14 are Cường's accepted list on the Week 3 prep page. D18 and D19 follow from the
decisions in Design.md section 4. D20 is proposed by Claude.

Besides the Rule 2 columns, the SQL must return "sluicegate.success": a JSON object with
@timestamp, user.name, host.name and event.id of the first login that qualifies.
"""

import sqlite3

import pytest
from conftest import DETECTIONS_DIR, AlertsFn, DetectFn
from test_rule_brute_force_attempt import IP, SAMPLE, failed, iso, line

RULE = "ssh_brute_force_success"
ATTEMPT_RULE = "ssh_brute_force_attempt"

# Skipping is safe here: test_rules.py fails on a misnamed rule file.
pytestmark = pytest.mark.skipif(
    not (DETECTIONS_DIR / f"{RULE}.sql").exists(), reason=f"{RULE}.sql is not written"
)
BURST = [failed(t) for t in (0, 10, 20, 30, 40)]  # last failure at 40 s


def login(
    offset: int, user: str = "deploy", method: str = "password", ip: str = IP
) -> str:
    return line(offset, f"Accepted {method} for {user} from {ip} port 60102 ssh2")


def test_d6_login_after_a_burst_is_one_critical_alert(
    alerts: AlertsFn, db: sqlite3.Connection
) -> None:
    users = ("admin", "ubuntu", "root", "postgres", "deploy")
    failures = [failed(t * 10, user=u) for t, u in enumerate(users)]
    lines = [*failures, login(55)]
    [alert] = alerts(RULE, lines)

    [(login_id,)] = db.execute(
        'SELECT "event.id" FROM events WHERE "event.outcome" = \'success\''
    )
    assert alert["sluicegate.severity"] == "critical"
    assert alert["threat.technique.id"] == ["T1110.003", "T1078"]
    assert alert["sluicegate.success"] == {
        "@timestamp": iso(55),
        "user.name": "deploy",
        "host.name": "LabSZ",
        "event.id": login_id,
    }
    # The episode is the failures; the login is evidence but not a failure.
    assert (alert["event.start"], alert["event.end"]) == (iso(0), iso(40))
    assert alert["sluicegate.failure_count"] == 5
    assert alert["sluicegate.evidence_event_count"] == 6
    assert login_id in alert["sluicegate.evidence_event_ids"]


def test_d7_login_65_seconds_later_is_only_an_attempt(detect: DetectFn) -> None:
    lines = [*BURST, login(105)]

    assert detect(RULE, lines) == []
    assert len(detect(ATTEMPT_RULE, lines)) == 1


def test_d8_failures_after_the_login_stay_in_the_episode(detect: DetectFn) -> None:
    [row] = detect(RULE, [*BURST, login(50), failed(150), failed(250)])

    assert iso(50) in row["sluicegate.success"]
    assert row["event.end"] == iso(250)
    assert row["sluicegate.failure_count"] == 7


def test_d9_login_from_another_ip_is_silent(detect: DetectFn) -> None:
    assert detect(RULE, [*BURST, login(50, ip="198.51.100.7")]) == []


@pytest.mark.parametrize(("offset", "alerts"), [(100, 1), (101, 0)])
def test_d10_success_window_boundary(
    detect: DetectFn, offset: int, alerts: int
) -> None:
    assert len(detect(RULE, [*BURST, login(offset)])) == alerts


def test_d14_login_before_the_burst_is_silent(detect: DetectFn) -> None:
    lines = [login(0), *(failed(t) for t in (10, 20, 30, 40, 50))]

    assert detect(RULE, lines) == []


def test_d18_first_login_that_qualifies_is_stored(detect: DetectFn) -> None:
    # The login at 15 s has only 2 failures before it; the one at 50 s has 5.
    early = login(15, user="early")
    lines = [*BURST[:2], early, *BURST[2:], login(50), login(55, user="late")]
    [row] = detect(RULE, lines)

    assert iso(50) in row["sluicegate.success"]


def test_d19_publickey_login_counts_as_success(detect: DetectFn) -> None:
    accepted = f"Accepted publickey for deploy from {IP} port 60102 ssh2: RSA SHA256:x"

    assert len(detect(RULE, [*BURST, line(50, accepted)])) == 1


def test_d20_login_in_the_same_second_as_the_last_failure(detect: DetectFn) -> None:
    # Syslog has no milliseconds, so only the line number shows which came first.
    assert len(detect(RULE, [*BURST, login(40)])) == 1


def test_a1_sample_is_silent(detect: DetectFn) -> None:
    assert detect(RULE, SAMPLE.read_text(encoding="utf-8").splitlines()) == []
