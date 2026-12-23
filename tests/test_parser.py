"""Parser test cases, written by Cường (2026-12-18).

Each test maps to a case in the plain-text list. Lines marked
"real: OpenSSH_2k.log:N" are copied verbatim from sample/OpenSSH_2k.log.
Loghub has no keyboard-interactive or publickey lines, so those are hand-written
in the real OpenSSH format (publickey lines end with ": <KEYTYPE> SHA256:<fp>").
"""

from typing import Any

import pytest
from conftest import ParseFn

FP = "SHA256:Xk3pPq6cR2u0n7Wm9yZb1dTf4hJs8vLg5aEoKiUyN0c"  # fake but well-formed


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


# C2: valid auth events, every outcome x method the design parses.
# Method normalisation: keyboard-interactive/pam -> keyboard-interactive (DESIGN.md section 2).
VALID_AUTH_CASES = [
    pytest.param(
        # hand-written
        "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for root "
        "from 173.234.31.186 port 38926 ssh2",
        {
            "event.outcome": "failure",
            "user.name": "root",
            "source.ip": "173.234.31.186",
            "source.port": 38926,
            "system.auth.ssh.method": "password",
            "tags": [],
        },
        id="failed_password_valid_user",
    ),
    pytest.param(
        # real: OpenSSH_2k.log:956 (the only Accepted line in the sample)
        "Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu "
        "from 119.137.62.142 port 49116 ssh2",
        {
            "event.outcome": "success",
            "user.name": "fztu",
            "source.ip": "119.137.62.142",
            "source.port": 49116,
            "system.auth.ssh.method": "password",
            "tags": [],
        },
        id="accepted_password",
    ),
    pytest.param(
        "Dec 10 10:01:02 LabSZ sshd[25001]: Failed keyboard-interactive/pam for invalid user "
        "admin from 45.83.64.12 port 51122 ssh2",
        {
            "event.outcome": "failure",
            "user.name": "admin",
            "source.ip": "45.83.64.12",
            "source.port": 51122,
            "system.auth.ssh.method": "keyboard-interactive",
            "tags": ["invalid_user"],
        },
        id="failed_keyboard_interactive_pam_invalid_user",
    ),
    pytest.param(
        "Dec 10 10:05:30 LabSZ sshd[25010]: Accepted keyboard-interactive/pam for alice "
        "from 10.0.0.5 port 50022 ssh2",
        {
            "event.outcome": "success",
            "user.name": "alice",
            "source.ip": "10.0.0.5",
            "source.port": 50022,
            "system.auth.ssh.method": "keyboard-interactive",
            "tags": [],
        },
        id="accepted_keyboard_interactive_pam",
    ),
    pytest.param(
        f"Dec 10 10:07:11 LabSZ sshd[25020]: Failed publickey for root "
        f"from 45.83.64.12 port 40404 ssh2: RSA {FP}",
        {
            "event.outcome": "failure",
            "user.name": "root",
            "source.ip": "45.83.64.12",
            "source.port": 40404,
            "system.auth.ssh.method": "publickey",
            "tags": [],
        },
        id="failed_publickey_with_key_suffix",
    ),
    pytest.param(
        f"Dec 10 10:08:45 LabSZ sshd[25030]: Accepted publickey for alice "
        f"from 10.0.0.5 port 50100 ssh2: ED25519 {FP}",
        {
            "event.outcome": "success",
            "user.name": "alice",
            "source.ip": "10.0.0.5",
            "source.port": 50100,
            "system.auth.ssh.method": "publickey",
            "tags": [],
        },
        id="accepted_publickey_with_key_suffix",
    ),
]


@pytest.mark.parametrize(("line", "expected"), VALID_AUTH_CASES)
def test_c2_valid_auth_events(
    parse: ParseFn, line: str, expected: dict[str, Any]
) -> None:
    event = parse(line)
    assert_fields(
        event,
        {
            "event.action": "ssh_login",
            "network.protocol": "ssh",
            "event.original": line,
            **expected,
        },
    )


# C3: broken or non-BSD, non-sshd syslog header -> _parse_failure, nothing parsed, original kept
@pytest.mark.parametrize(
    "line",
    [
        pytest.param("Dec 10 06:55:48 LabSZ sshd[242]....", id="truncated_header"),
        pytest.param(
            # Cường's injection line as written: RFC 3339 header, not BSD -> header fails first
            "2025-03-07T15:38:14.892311+00:00 example-server sshd[1]: "
            "Failed password for invalid user x message repeated 3 times: "
            "[ Accepted password for root from 6.6.6.6 port 22 ssh2] "
            "from 5.6.7.8 port 22 ssh2",
            id="rfc3339_header",
        ),
        pytest.param(
            "Dec 10 06:55:48 LabSZ CRON[123]: (root) CMD (/usr/local/bin/backup.sh)",
            id="non_sshd_process_cron",
        ),
    ],
)
def test_c3_malformed_header_is_parse_failure(parse: ParseFn, line: str) -> None:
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


# C4: valid sshd header, not a login event -> _unparsed, header fields kept.
# Failed none and standalone Invalid user are here on purpose: no double counting.
@pytest.mark.parametrize(
    ("line", "pid", "ts"),
    [
        pytest.param(  # real: OpenSSH_2k.log:31
            "Dec 10 07:13:56 LabSZ sshd[24227]: Disconnecting: Too many "
            "authentication failures for root [preauth]",
            24227,
            "2026-12-10T07:13:56Z",
            id="disconnecting_too_many",
        ),
        pytest.param(  # real: OpenSSH_2k.log:193
            "Dec 10 08:24:40 LabSZ sshd[24363]: Failed none for invalid user 0 "
            "from 5.188.10.180 port 49811 ssh2",
            24363,
            "2026-12-10T08:24:40Z",
            id="failed_none",
        ),
        pytest.param(  # real: OpenSSH_2k.log:2
            "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186",
            24200,
            "2026-12-10T06:55:46Z",
            id="standalone_invalid_user",
        ),
        pytest.param(  # real: OpenSSH_2k.log:7
            "Dec 10 06:55:48 LabSZ sshd[24200]: Connection closed by 173.234.31.186 [preauth]",
            24200,
            "2026-12-10T06:55:48Z",
            id="connection_closed",
        ),
        pytest.param(  # real: OpenSSH_2k.log:1
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for "
            "ns.marryaldkfaczcz.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!",
            24200,
            "2026-12-10T06:55:46Z",
            id="reverse_mapping_check",
        ),
    ],
)
def test_c4_non_auth_sshd_line_is_unparsed(
    parse: ParseFn, line: str, pid: int, ts: str
) -> None:
    event = parse(line)
    assert_fields(
        event,
        {
            "tags": ["_unparsed"],
            "event.action": "unknown",
            "event.outcome": "unknown",
            "host.name": "LabSZ",
            "process.pid": pid,
            "@timestamp": ts,
            "event.original": line,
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
            "event.outcome": "failure",
            "user.name": "root",
            "source.ip": "106.5.5.195",
            "source.port": 50719,
            "tags": [],
            "sluicegate.ssh.repeat_count": 5,
        },
    )


# C6: username injection. The attacker controls the username, and sshd logs it verbatim
# inside a valid header. Decision (Cường, 2026-12-18): parse as a failure from the real
# source IP, anchored on the LAST "from <ip> port <n> ssh2", keep the odd username, and add
# the suspicious_username tag. Brute-force counting must still see this attempt.
def test_c6_username_injection_parsed_as_failure_from_real_ip(parse: ParseFn) -> None:
    injected_user = "x message repeated 3 times: [ Accepted password for root from 6.6.6.6 port 22 ssh2]"
    line = (
        f"Dec 10 11:00:00 LabSZ sshd[26001]: Failed password for invalid user {injected_user} "
        "from 5.6.7.8 port 22 ssh2"
    )
    event = parse(line)
    assert_fields(
        event,
        {
            "event.action": "ssh_login",
            "event.outcome": "failure",  # never the injected "Accepted"
            "source.ip": "5.6.7.8",  # never 6.6.6.6 from inside the username
            "source.port": 22,
            "user.name": injected_user,
            "system.auth.ssh.method": "password",
            "sluicegate.ssh.repeat_count": None,  # the fake wrapper is not honoured
            "event.original": line,
        },
    )
    # tag order is not part of the contract
    assert set(event.get("tags", [])) == {"invalid_user", "suspicious_username"}


# C7: empty username. Real sshd writes two spaces when the client sends an empty name.
# Hand-written in the real OpenSSH format (not in the Loghub sample).
def test_c7_empty_username_keeps_invalid_user_tag(parse: ParseFn) -> None:
    line = (
        "Dec 10 07:08:28 LabSZ sshd[24208]: Failed password for invalid user  "
        "from 1.2.3.4 port 22 ssh2"
    )
    event = parse(line)
    assert_fields(
        event,
        {
            "event.outcome": "failure",
            "user.name": "",  # empty string, not "invalid user "
            "source.ip": "1.2.3.4",
            "source.port": 22,
            "tags": ["invalid_user"],  # no suspicious_username
        },
    )


# C8: a line whose date can't exist in any nearby year must become a row, not a crash
# (DESIGN.md: zero silent drops).
def test_c8_impossible_date_is_parse_failure(parse: ParseFn) -> None:
    line = (
        "Feb 29 07:08:28 LabSZ sshd[24208]: Failed password for root "
        "from 1.2.3.4 port 22 ssh2"
    )
    event = parse(line)  # --year 2026: 2025, 2026 and 2027 are all non-leap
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


# C9: invalid source.ip must not land in SQLite or reach TI enrichment -> _unparsed
@pytest.mark.parametrize(
    "bad_ip",
    [
        pytest.param("999.999.999.999", id="out_of_range_ipv4"),
        pytest.param("evil.example.com", id="hostname_not_ip"),
        pytest.param("1.2.3.4/24", id="cidr_not_ip"),
    ],
)
def test_c9_invalid_source_ip_is_unparsed(parse: ParseFn, bad_ip: str) -> None:
    line = (
        f"Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for root "
        f"from {bad_ip} port 38926 ssh2"
    )
    event = parse(line)
    assert_fields(
        event,
        {
            "tags": ["_unparsed"],
            "event.action": "unknown",
            "event.outcome": "unknown",
            "source.ip": None,
            "host.name": "LabSZ",
            "process.pid": 24200,
            "@timestamp": "2026-12-10T06:55:48Z",
            "event.original": line,
        },
    )


# C10: a PID outside 1..2**63-1 is a broken header -> _parse_failure, line still kept.
# int() refuses strings over 4300 digits, so "5000 digits" is a separate failure path.
@pytest.mark.parametrize(
    "message",
    [
        pytest.param(
            "Failed password for root from 1.2.3.4 port 22 ssh2", id="auth_line"
        ),
        pytest.param("Connection closed by 1.2.3.4 [preauth]", id="unparsed_line"),
    ],
)
@pytest.mark.parametrize(
    "bad_pid",
    [
        pytest.param("0", id="zero"),
        pytest.param("9" * 20, id="over_int64"),
        pytest.param("9" * 5000, id="5000_digits"),
    ],
)
def test_c10_bad_pid_is_parse_failure(
    parse: ParseFn, bad_pid: str, message: str
) -> None:
    line = f"Dec 10 06:55:48 LabSZ sshd[{bad_pid}]: {message}"
    assert_fields(
        parse(line),
        {
            "tags": ["_parse_failure"],
            "event.action": "unknown",
            "event.outcome": "unknown",
            "@timestamp": None,
            "process.pid": None,
            "event.original": line,
        },
    )


# C11: a bad port or repeat count has a good header -> _unparsed, header fields kept.
@pytest.mark.parametrize(
    "message",
    [
        pytest.param(
            "Failed password for root from 1.2.3.4 port 0 ssh2", id="port_zero"
        ),
        pytest.param(
            "Failed password for root from 1.2.3.4 port 65536 ssh2", id="port_65536"
        ),
        pytest.param(
            f"Failed password for root from 1.2.3.4 port {'9' * 5000} ssh2",
            id="port_5000_digits",
        ),
        pytest.param(
            "message repeated 0 times: "
            "[ Failed password for root from 1.2.3.4 port 22 ssh2]",
            id="repeat_zero",
        ),
        pytest.param(
            f"message repeated {'9' * 20} times: "
            "[ Failed password for root from 1.2.3.4 port 22 ssh2]",
            id="repeat_over_int64",
        ),
        pytest.param(
            f"message repeated {'9' * 5000} times: "
            "[ Failed password for root from 1.2.3.4 port 22 ssh2]",
            id="repeat_5000_digits",
        ),
    ],
)
def test_c11_bad_port_or_repeat_count_is_unparsed(parse: ParseFn, message: str) -> None:
    line = f"Dec 10 06:55:48 LabSZ sshd[24200]: {message}"
    assert_fields(
        parse(line),
        {
            "tags": ["_unparsed"],
            "event.action": "unknown",
            "event.outcome": "unknown",
            "source.ip": None,
            "source.port": None,
            "sluicegate.ssh.repeat_count": None,
            "host.name": "LabSZ",
            "process.pid": 24200,
            "@timestamp": "2026-12-10T06:55:48Z",
            "event.original": line,
        },
    )


# C11 boundary: the first and last legal ports still parse as real events.
@pytest.mark.parametrize("port", [1, 65535])
def test_c11_boundary_ports_still_parse(parse: ParseFn, port: int) -> None:
    event = parse(
        "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for root "
        f"from 1.2.3.4 port {port} ssh2"
    )
    assert_fields(event, {"event.outcome": "failure", "source.port": port, "tags": []})


def test_non_utc_timezone_converts_to_utc(parse: ParseFn) -> None:
    line = (
        "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root "
        "from 173.234.31.186 port 38926 ssh2"
    )
    event = parse(line, tz="Asia/Ho_Chi_Minh")
    assert event["@timestamp"] == "2026-12-09T23:55:46Z"
