from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

_ROLLOVER_THRESHOLD = timedelta(days=183)
_ISO_FMT = "%Y-%m-%dT%H:%M:%SZ"


class YearResolver:
    def __init__(self, year: int, tz: str = "UTC") -> None:
        self.active_year = year
        self.tz = ZoneInfo(tz)
        self.high_water_ts: datetime | None = None
        self.out_of_order_lines: int = 0

    def _build_utc(self, ts_text: str, year: int) -> datetime | None:
        cleaned = ts_text.strip()
        if not cleaned:
            return None
        try:
            naive = datetime.strptime(f"{year} {cleaned}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        utc_time = naive.replace(tzinfo=self.tz).astimezone(timezone.utc)
        return utc_time

    def resolve(self, ts_text: str) -> str:
        candidate = self._build_utc(ts_text, self.active_year)
        # First run
        if self.high_water_ts is None:
            if candidate is None:
                raise ValueError(f"Invalid syslog timestamp: {ts_text!r}")
            self.high_water_ts = candidate
            return self.high_water_ts.strftime(_ISO_FMT)
        if candidate is not None:
            delta = candidate - self.high_water_ts
            if timedelta(0) <= delta < _ROLLOVER_THRESHOLD:
                # Normal forward
                self.high_water_ts = candidate
                result = candidate
            elif delta <= -_ROLLOVER_THRESHOLD:
                # Backward rollover (Dec -> Jan)
                self.active_year += 1
                result = self._build_utc(ts_text, self.active_year)
                if result is None:
                    raise ValueError(
                        f"Invalid timestamp: {self.active_year} {ts_text!r}"
                    )
                self.high_water_ts = result
            elif delta >= _ROLLOVER_THRESHOLD:
                # Forward wrapperound (Dec after Jan)
                self.out_of_order_lines += 1
                result = self._build_utc(ts_text, self.active_year - 1)
                if result is None:
                    raise ValueError(
                        f"Invalid timestamp: {self.active_year - 1} {ts_text!r}"
                    )
            elif -_ROLLOVER_THRESHOLD < delta < timedelta(0):
                # Same-year backward
                self.out_of_order_lines += 1
                result = self._build_utc(ts_text, self.active_year)
        else:
            # malformed or Feb 29 on non-leap year
            prev_year = self._build_utc(ts_text, self.active_year - 1)
            next_year = self._build_utc(ts_text, self.active_year + 1)

            if (
                next_year is not None
                and abs(next_year - self.high_water_ts) < _ROLLOVER_THRESHOLD
            ):
                self.high_water_ts = next_year
                self.active_year += 1
                result = next_year
            elif (
                prev_year is not None
                and abs(prev_year - self.high_water_ts) < _ROLLOVER_THRESHOLD
            ):
                result = prev_year
                self.out_of_order_lines += 1
            # delta >= _ROLLOVER_THRESHOLD is not probable since the day is Feb 29
            else:
                raise ValueError(f"Invalid syslog timestamp: {ts_text!r}")
        return result.strftime(_ISO_FMT)
