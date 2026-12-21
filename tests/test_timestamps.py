"""Year-rollover cases (DESIGN.md section 2), written by Cường (2026-12-18).

delta = this line's timestamp in active_year - high_water_ts
  normal forward      0 <= delta < 183d   -> active_year, hw advances
  backward rollover   delta <= -183d      -> active_year + 1, both advance
  forward wraparound  delta >= +183d      -> active_year - 1 for this line only, ood += 1
  same-year backward  -183d < delta < 0   -> active_year, both unchanged, ood += 1
The first stamp only seeds the state (active_year = --year).
All stamps are UTC here; --tz is tested separately.
"""

import pytest
from conftest import Resolved, ResolveFn


@pytest.mark.parametrize(
    ("stamps", "year", "expected"),
    [
        pytest.param(
            ["Dec 10 06:55:46", "Dec 11 06:55:46"],
            2026,
            Resolved(
                ["2026-12-10T06:55:46Z", "2026-12-11T06:55:46Z"],
                2026,
                "2026-12-11T06:55:46Z",
                0,
            ),
            id="normal_forward",
        ),
        pytest.param(
            # delta == 0 is normal forward, not out of order (Loghub has many same-second lines)
            ["Dec 10 06:55:46", "Dec 10 06:55:46"],
            2026,
            Resolved(
                ["2026-12-10T06:55:46Z", "2026-12-10T06:55:46Z"],
                2026,
                "2026-12-10T06:55:46Z",
                0,
            ),
            id="same_second_is_not_out_of_order",
        ),
        pytest.param(
            ["Nov 15 10:00:00", "Feb  1 10:00:00"],
            2026,
            Resolved(
                ["2026-11-15T10:00:00Z", "2027-02-01T10:00:00Z"],
                2027,
                "2027-02-01T10:00:00Z",
                0,
            ),
            id="backward_rollover_nov_to_feb",
        ),
        pytest.param(
            ["Dec 31 23:59:59", "Jan  1 00:00:00", "Dec 31 23:59:58"],
            2026,
            Resolved(
                [
                    "2026-12-31T23:59:59Z",
                    "2027-01-01T00:00:00Z",
                    "2026-12-31T23:59:58Z",
                ],
                2027,
                "2027-01-01T00:00:00Z",
                1,
            ),
            id="forward_wraparound_dec_jan_dec",
        ),
        pytest.param(
            ["Jan  1 00:00:00", "Dec 31 23:59:59", "Jan  1 00:00:01"],
            2026,
            Resolved(
                [
                    "2026-01-01T00:00:00Z",
                    "2025-12-31T23:59:59Z",
                    "2026-01-01T00:00:01Z",
                ],
                2026,
                "2026-01-01T00:00:01Z",
                1,
            ),
            id="forward_wraparound_jan_dec_jan",
        ),
        pytest.param(
            ["Mar 15 10:00:00", "Feb 28 10:00:00"],
            2026,
            Resolved(
                ["2026-03-15T10:00:00Z", "2026-02-28T10:00:00Z"],
                2026,
                "2026-03-15T10:00:00Z",
                1,
            ),
            id="same_year_backward_days",
        ),
        pytest.param(
            ["Dec 10 07:00:05", "Dec 10 06:59:58"],
            2026,
            Resolved(
                ["2026-12-10T07:00:05Z", "2026-12-10T06:59:58Z"],
                2026,
                "2026-12-10T07:00:05Z",
                1,
            ),
            id="same_year_backward_seconds",
        ),
    ],
)
def test_year_resolution(
    resolve: ResolveFn, stamps: list[str], year: int, expected: Resolved
) -> None:
    assert resolve(stamps, year) == expected


# Boundaries: 183d exactly vs one second less, in both directions (< vs <= off-by-one).
# 2026-01-01 + 183d = 2026-07-03 00:00:00; 2026-12-31 - 183d = 2026-07-01 00:00:00.
@pytest.mark.parametrize(
    ("stamps", "expected"),
    [
        pytest.param(
            ["Jan  1 00:00:00", "Jul  2 23:59:59"],  # +182d 23:59:59
            Resolved(
                ["2026-01-01T00:00:00Z", "2026-07-02T23:59:59Z"],
                2026,
                "2026-07-02T23:59:59Z",
                0,
            ),
            id="forward_182d_235959_is_normal",
        ),
        pytest.param(
            ["Jan  1 00:00:00", "Jul  3 00:00:00"],  # +183d 00:00:00
            Resolved(
                ["2026-01-01T00:00:00Z", "2025-07-03T00:00:00Z"],
                2026,
                "2026-01-01T00:00:00Z",
                1,
            ),
            id="forward_183d_is_wraparound",
        ),
        pytest.param(
            ["Dec 31 00:00:00", "Jul  1 00:00:01"],  # -182d 23:59:59
            Resolved(
                ["2026-12-31T00:00:00Z", "2026-07-01T00:00:01Z"],
                2026,
                "2026-12-31T00:00:00Z",
                1,
            ),
            id="backward_182d_235959_is_same_year",
        ),
        pytest.param(
            ["Dec 31 00:00:00", "Jul  1 00:00:00"],  # -183d 00:00:00
            Resolved(
                ["2026-12-31T00:00:00Z", "2027-07-01T00:00:00Z"],
                2027,
                "2027-07-01T00:00:00Z",
                0,
            ),
            id="backward_183d_is_rollover",
        ),
    ],
)
def test_183_day_boundaries(
    resolve: ResolveFn, stamps: list[str], expected: Resolved
) -> None:
    assert resolve(stamps, 2026) == expected


def test_leap_day_after_rollover(resolve: ResolveFn) -> None:
    # "Feb 29" does not exist in active_year 2027: computing delta naively raises ValueError.
    result = resolve(["Dec 31 23:00:00", "Feb 29 01:00:00"], 2027)
    assert result == Resolved(
        ["2027-12-31T23:00:00Z", "2028-02-29T01:00:00Z"],
        2028,
        "2028-02-29T01:00:00Z",
        0,
    )


def test_leap_day_with_no_leap_neighbour_raises(resolve: ResolveFn) -> None:
    # Contract: the resolver raises, and the caller (parse_line) turns it into a
    # _parse_failure row (see test_c8 in test_parser.py).
    with pytest.raises(ValueError):
        resolve(["Jan  1 00:00:00", "Feb 29 00:00:00"], 2026)


def test_non_utc_timezone_shifts_to_utc(resolve: ResolveFn) -> None:
    # Asia/Ho_Chi_Minh is UTC+7: 06:55:46 local on Dec 10 is 23:55:46 UTC on Dec 9.
    result = resolve(["Dec 10 06:55:46"], 2026, tz="Asia/Ho_Chi_Minh")
    assert result == Resolved(
        ["2026-12-09T23:55:46Z"],
        2026,
        "2026-12-09T23:55:46Z",
        0,
    )
