"""Shared pytest fixtures for SluiceGate.

Two adapter fixtures are the only places that know your real signatures:

- `parse(line, line_number=1, file_path=FILE_PATH, created=CREATED)` -> flat dict keyed
  by ECS dotted names ("source.ip", "event.outcome", ...). One line, no year state.
- `resolve(stamps, year)` -> `Resolved`: feeds BSD syslog stamps ("Dec 10 06:55:46")
  through the year-rollover logic in order and reports the result and the final state.

Why adapters: the parser, the Pydantic model and where the rollover state lives are
yours to design (zone 1). When a signature changes, you edit one fixture, not 30 tests.
"""

from collections.abc import Callable
from typing import Any, NamedTuple

import pytest
from sluicegate.parser import parse_line
# Defaults that match the case list: --year 2026, --tz UTC.
YEAR = 2026
TZ = "UTC"
FILE_PATH = "/sample/OpenSSH_2k.log"
CREATED = "2026-12-18T00:00:00Z"  # event.created: one pipeline clock value per run

ParseFn = Callable[..., dict[str, Any]]


class Resolved(NamedTuple):
    """Result of running a sequence of syslog stamps through the rollover logic."""

    timestamps: list[str]  # one ISO-8601 UTC @timestamp per input stamp, in order
    active_year: int  # state after the last stamp
    high_water_ts: str  # ISO-8601 UTC, state after the last stamp
    out_of_order_lines: int  # counter after the last stamp


ResolveFn = Callable[[list[str], int], Resolved]


@pytest.fixture
def parse() -> ParseFn:
    def _parse(line: str, line_number: int=1, file_path:str= FILE_PATH, created: str = CREATED) -> dict[str, Any]:
        event = parse_line(
            line=line,
            line_number=line_number,
            file_path=file_path,
            created=created,
            year=YEAR,
            tz=TZ,
        )
        return event.model_dump(by_alias = True)
    return _parse


@pytest.fixture
def resolve() -> ResolveFn:
    """Run BSD syslog stamps through the year-rollover logic, in order.

    TODO(Cường): wire this to your rollover code, for example:

        from sluicegate.timestamps import YearResolver
        def _resolve(stamps, year):
            r = YearResolver(year=year, tz=TZ)
            out = [r.resolve(s) for s in stamps]
            return Resolved(out, r.active_year, r.high_water_ts, r.out_of_order_lines)
        return _resolve
    """

    def _not_wired(stamps: list[str], year: int) -> Resolved:
        pytest.fail("resolve fixture is not wired to the rollover logic yet (tests/conftest.py)")

    return _not_wired
