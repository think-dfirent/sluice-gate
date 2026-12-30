"""Rule 2 (ssh_brute_force_attempt): cases D1-D5 and the sample count from A1.

DRAFT: written from the Week 3 prep page before Cường accepted the case list.
They assume the recommended answers: an episode is every failure joined by gaps of
300 s or less (question 1), and the threshold counts attempts, not rows (question 2).

The rule's SQL must return at least these columns, named as in the alert schema:
source.ip, event.start, event.end, sluicegate.failure_count and
sluicegate.evidence_event_count.
"""

from datetime import datetime, timedelta
from pathlib import Path

import pytest
from conftest import DetectFn

RULE = "ssh_brute_force_attempt"
SAMPLE = Path(__file__).parents[1] / "sample" / "OpenSSH_2k.log"
IP = "203.0.113.99"
BASE = datetime(2026, 12, 10, 9, 0, 0)


def line(offset: int, message: str) -> str:
    """One sshd line, `offset` seconds after 09:00:00."""
    stamp = (BASE + timedelta(seconds=offset)).strftime("%b %d %H:%M:%S")
    return f"{stamp} LabSZ sshd[2001]: {message}"


def failed(offset: int, user: str = "root", method: str = "password") -> str:
    return line(offset, f"Failed {method} for {user} from {IP} port 60101 ssh2")


def iso(offset: int) -> str:
    return (BASE + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_d1_five_failures_in_45_seconds_is_one_alert(detect: DetectFn) -> None:
    rows = detect(RULE, [failed(t) for t in (0, 11, 22, 34, 45)])

    assert len(rows) == 1
    assert rows[0]["source.ip"] == IP
    assert rows[0]["event.start"] == iso(0)
    assert rows[0]["event.end"] == iso(45)
    assert rows[0]["sluicegate.failure_count"] == 5
    assert rows[0]["sluicegate.evidence_event_count"] == 5


def test_d2_message_repeated_counts_every_attempt(detect: DetectFn) -> None:
    repeated = (
        f"message repeated 5 times: [ Failed password for root from {IP} "
        "port 60101 ssh2]"
    )
    rows = detect(RULE, [failed(0), line(13, repeated)])

    assert len(rows) == 1
    assert rows[0]["sluicegate.failure_count"] == 6
    assert rows[0]["sluicegate.evidence_event_count"] == 2


def test_d3_five_failures_over_65_seconds_is_silent(detect: DetectFn) -> None:
    pam = (
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
        f"tty=ssh ruser= rhost={IP} user=deploy"
    )
    failures = [failed(t, user="deploy") for t in (0, 20, 40, 55, 65)]
    lines = [line(0, pam), *failures[:4], line(65, pam), failures[4]]

    assert detect(RULE, lines) == []


def test_d4_failed_publickey_is_not_counted(detect: DetectFn) -> None:
    lines = [failed(t, method="publickey") for t in (0, 7, 14, 21, 30)]

    assert detect(RULE, lines) == []


@pytest.mark.parametrize(("last", "alerts"), [(60, 1), (61, 0)])
def test_d5_window_boundary(detect: DetectFn, last: int, alerts: int) -> None:
    rows = detect(RULE, [failed(t) for t in (0, 15, 30, 45, last)])

    assert len(rows) == alerts


@pytest.mark.parametrize(
    ("gap", "expected"),
    [
        (300, [(iso(0), iso(380), 10)]),
        (301, [(iso(0), iso(40), 5), (iso(341), iso(381), 5)]),
    ],
)
def test_d5_episode_gap_boundary(
    detect: DetectFn, gap: int, expected: list[tuple[str, str, int]]
) -> None:
    first_wave = [0, 10, 20, 30, 40]
    second_wave = [t + 40 + gap for t in first_wave]
    rows = detect(RULE, [failed(t) for t in first_wave + second_wave])

    assert (
        sorted(
            (r["event.start"], r["event.end"], r["sluicegate.failure_count"])
            for r in rows
        )
        == expected
    )


def test_a1_sample_gives_twelve_alerts(detect: DetectFn) -> None:
    rows = detect(RULE, SAMPLE.read_text(encoding="utf-8").splitlines())

    assert len(rows) == 12
    starts = {r["source.ip"]: r["event.start"] for r in rows}
    # Question 1: the slow failures before the burst belong to the episode.
    assert starts["185.190.58.151"] == "2026-12-10T09:07:58Z"
    # Question 2: this IP reaches 5 only through a "message repeated" line.
    assert "5.36.59.76" in starts
