"""event.id cases (DESIGN.md section 3), written by Cường (2026-12-18).

event.id = sha256(json.dumps([log.file.path, sluicegate.log.line_number, event.original]))
"""

import hashlib
import json
import re

import pytest

from conftest import FILE_PATH, ParseFn

PARSED = (
    "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user "
    "webmaster from 173.234.31.186 port 38926 ssh2"
)
UNPARSED = (
    "Dec 10 06:55:48 LabSZ sshd[24200]: Connection closed by 173.234.31.186 [preauth]"
)
PARSE_FAILURE = "Dec 10 06:55:48 LabSZ sshd[242]...."

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def test_same_input_gives_same_id(parse: ParseFn) -> None:
    first = parse(PARSED, line_number=6)["event.id"]
    second = parse(PARSED, line_number=6)["event.id"]
    assert first == second


def test_id_matches_documented_formula(parse: ParseFn) -> None:
    # Pins the exact formula, so a later refactor (e.g. different json.dumps separators)
    # can't silently change every id and break INSERT OR IGNORE idempotency.
    expected = hashlib.sha256(
        json.dumps([FILE_PATH, 6, PARSED]).encode("utf-8")
    ).hexdigest()
    assert parse(PARSED, line_number=6)["event.id"] == expected


def test_rotated_file_path_gives_different_id(parse: ParseFn) -> None:
    current = parse(PARSED, line_number=6, file_path="/var/log/auth.log")["event.id"]
    rotated = parse(PARSED, line_number=6, file_path="/var/log/auth.log.1")["event.id"]
    assert current != rotated


def test_event_created_does_not_change_id(parse: ParseFn) -> None:
    run1 = parse(PARSED, line_number=6, created="2026-12-18T00:00:00Z")["event.id"]
    run2 = parse(PARSED, line_number=6, created="2026-12-19T09:30:00Z")["event.id"]
    assert run1 == run2


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(PARSED, id="parsed_auth"),
        pytest.param(UNPARSED, id="unparsed"),
        pytest.param(PARSE_FAILURE, id="parse_failure"),
    ],
)
def test_every_family_gets_a_deterministic_id(parse: ParseFn, line: str) -> None:
    first = parse(line, line_number=3)["event.id"]
    assert HEX64.match(first), f"not a 64-char lowercase hex sha256: {first!r}"
    assert parse(line, line_number=3)["event.id"] == first
