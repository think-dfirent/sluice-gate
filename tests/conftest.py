"""Shared pytest fixtures for SluiceGate.

The only place that knows the parser's real signature is the `parse` fixture
below. Every test calls `parse(line, line_number=...)` and gets back a flat
dict keyed by ECS dotted names ("source.ip", "event.outcome", ...).

Why an adapter: the parser and the Pydantic model are yours to design (zone 1).
When you change the signature (where the year/tz state lives, what the model
is called, how it serialises), you edit this one fixture, not 5+ tests.
"""

from collections.abc import Callable
from typing import Any

import pytest

ParseFn = Callable[..., dict[str, Any]]

# Defaults that match the case list: --year 2026, --tz UTC.
YEAR = 2026
TZ = "UTC"
FILE_PATH = "/data/OpenSSH_2k.log"


@pytest.fixture
def parse() -> ParseFn:
    """Parse one raw line into a flat ECS dict.

    TODO(Cường): wire this to your parser once it exists, for example:

        from sluicegate.parser import parse_line
        def _parse(line: str, line_number: int = 1) -> dict[str, Any]:
            event = parse_line(line, line_number=line_number, file_path=FILE_PATH,
                               year=YEAR, tz=TZ)
            return event.model_dump(by_alias=True)   # keys like "source.ip"
        return _parse

    Until then every parser test fails red on purpose (TDD).
    """

    def _not_wired(line: str, line_number: int = 1) -> dict[str, Any]:
        pytest.fail("parse fixture is not wired to the parser yet (tests/conftest.py)")

    return _not_wired
