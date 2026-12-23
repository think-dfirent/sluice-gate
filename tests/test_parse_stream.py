"""Year rollover through the REAL parse path, not just the resolver on its own.

The resolver tests in test_timestamps.py prove the rollover logic. These prove the
parser actually uses it, which is what an ingest run across New Year needs.
"""

from conftest import ParseLinesFn

HOST = "LabSZ sshd[24200]: Connection closed by 173.234.31.186 [preauth]"


def test_new_year_rolls_over_in_parsed_events(parse_lines: ParseLinesFn) -> None:
    events = parse_lines([f"Dec 31 23:59:59 {HOST}", f"Jan  1 00:00:01 {HOST}"], 2026)
    assert [e["@timestamp"] for e in events] == [
        "2026-12-31T23:59:59Z",
        "2027-01-01T00:00:01Z",
    ]


def test_out_of_order_line_keeps_its_own_year(parse_lines: ParseLinesFn) -> None:
    # Dec 31 -> Jan 1 -> a late Dec 31 line: the third one belongs to 2026, not 2027.
    events = parse_lines(
        [
            f"Dec 31 23:59:59 {HOST}",
            f"Jan  1 00:00:00 {HOST}",
            f"Dec 31 23:59:58 {HOST}",
        ],
        2026,
    )
    assert [e["@timestamp"] for e in events] == [
        "2026-12-31T23:59:59Z",
        "2027-01-01T00:00:00Z",
        "2026-12-31T23:59:58Z",
    ]


def test_bad_pid_line_does_not_move_the_year(parse_lines: ParseLinesFn) -> None:
    # If the broken Jan 1 line set the year state, Dec 31 would resolve to 2025.
    events = parse_lines(
        [f"Jan  1 00:00:00 {HOST.replace('24200', '0')}", f"Dec 31 23:59:59 {HOST}"],
        2026,
    )
    assert [e["@timestamp"] for e in events] == [None, "2026-12-31T23:59:59Z"]
