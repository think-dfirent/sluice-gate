"""Parser test cases C1-C5, written by Cường (2026-12-18).

Each test maps 1:1 to a case in the plain-text list. Lines marked
"real: OpenSSH_2k.log:N" are copied verbatim from sample/OpenSSH_2k.log.
"""

from typing import Any

import pytest

from conftest import ParseFn


def assert_fields(event: dict[str, Any], expected: dict[str, Any]) -> None:
    """Compare only the fields a case cares about, and report all mismatches at once."""
    mismatches = {
        key: (event.get(key, "<missing>"), want)
        for key, want in expected.items()
        if event.get(key, "<missing>") != want
    }
    assert not mismatches, f"field mismatches (got, want): {mismatches}"


# C1: the most common attack line (real: OpenSSH_2k.log:6)
def test_c1_failed_password_invalid_user(parse: ParseFn) -> None:
    line = (
        "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user "
        "webmaster from 173.234.31.186 port 38926 ssh2"
    )
    event = parse(line)
    assert_fields(
        event,
        {
            "event.outcome": "failure",
            "event.action": "ssh_login",
            "user.name": "webmaster",
            "source.ip": "173.234.31.186",
            "source.port": 38926,
            "system.auth.ssh.method": "password",
            "tags": ["invalid_user"],
            "@timestamp": "2026-12-10T06:55:48Z",
            "event.original": line,
        },
    )


# C2: failed password for a valid user, so no invalid_user tag (hand-written line)
def test_c2_failed_password_valid_user(parse: ParseFn) -> None:
    line = (
        "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for root "
        "from 173.234.31.186 port 38926 ssh2"
    )
    event = parse(line)
    assert_fields(
        event,
        {
            "event.outcome": "failure",
            "event.action": "ssh_login",
            "user.name": "root",
            "source.ip": "173.234.31.186",
            "source.port": 38926,
            "system.auth.ssh.method": "password",
            "tags": [],
            "@timestamp": "2026-12-10T06:55:48Z",
        },
    )


# C3: broken syslog header -> _parse_failure, nothing parsed, original kept
def test_c3_malformed_header_is_parse_failure(parse: ParseFn) -> None:
    line = "Dec 10 06:55:48 LabSZ sshd[242]...."
    event = parse(line)
    assert_fields(
        event,
        {
            "tags": ["_parse_failure"],
            "@timestamp": None,
            "event.action": "unknown",
            "event.outcome": "unknown",
            "event.original": line,
        },
    )


# C4: valid sshd line that is not a login event -> _unparsed (real: OpenSSH_2k.log:31)
def test_c4_non_auth_sshd_line_is_unparsed(parse: ParseFn) -> None:
    line = (
        "Dec 10 07:13:56 LabSZ sshd[24227]: Disconnecting: Too many "
        "authentication failures for root [preauth]"
    )
    event = parse(line)
    assert_fields(
        event,
        {
            "tags": ["_unparsed"],
            "event.action": "unknown",
            "event.outcome": "unknown",
            # header is still valid, so these are kept (DESIGN.md section 2)
            "host.name": "LabSZ",
            "process.pid": 24227,
            "@timestamp": "2026-12-10T07:13:56Z",
        },
    )


# C5: "message repeated N times" wrapper -> one event + repeat_count (real: OpenSSH_2k.log:285)
def test_c5_repeated_wrapper_parsed_once(parse: ParseFn) -> None:
    line = (
        "Dec 10 08:39:59 LabSZ sshd[24408]: message repeated 5 times: "
        "[ Failed password for root from 106.5.5.195 port 50719 ssh2]"
    )
    event = parse(line)
    assert_fields(
        event,
        {
            "event.outcome": "failure",  # case list also said "success": see PR notes
            "user.name": "root",
            "source.ip": "106.5.5.195",
            "source.port": 50719,
            "tags": [],
            "sluicegate.ssh.repeat_count": 5,
        },
    )
