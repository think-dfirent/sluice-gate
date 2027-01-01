import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

HEADER_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<body>.*)$"
)
REPEAT_RE = re.compile(
    r"^message repeated (?P<n>\d+) times:\s*\[\s*(?P<inner>.*?)\s*\]$"
)
FAILED_PW_RE = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port (?P<port>\d+) (?P<proto>\S+)$"
)


@dataclass
class Event:
    ts: int
    host: str
    ip: str
    user: str
    repeated: bool = False
    repeat_count: int = 1


@dataclass
class Episode:
    key: str
    first_seen: int
    last_seen: int
    count: int
    rows: int = 0
    users: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)

    @property
    def mitre(self) -> str:
        return "T1110.001" if len(self.users) == 1 else "T1110.003"


def fmt_utc(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_failures(path: Path, year: int = 2026) -> list[Event]:
    events: list[Event] = []
    for line in path.read_text(
        encoding="utf-8", errors="backslashreplace"
    ).splitlines():
        hm = HEADER_RE.match(line)
        if not hm:
            continue
        body = hm["body"]
        repeated = False
        repeat_count = 1
        rm = REPEAT_RE.match(body)
        if rm:
            body = rm["inner"]
            repeated = True
            repeat_count = int(rm["n"])
        fm = FAILED_PW_RE.match(body)
        if not fm:
            continue
        dt = datetime.strptime(
            f"{year} {hm['mon']} {hm['day']} {hm['time']}", "%Y %b %d %H:%M:%S"
        ).replace(tzinfo=UTC)
        user = fm["user"].strip() or "<empty>"
        events.append(
            Event(
                int(dt.timestamp()),
                hm["host"],
                fm["ip"],
                user,
                repeated,
                repeat_count,
            )
        )
    events.sort(key=lambda e: e.ts)
    return events


def _has_burst(group: list[Event], threshold: int, window: int) -> bool:
    dq: deque[Event] = deque()
    attempts = 0
    for ev in group:
        dq.append(ev)
        attempts += ev.repeat_count
        while dq and (ev.ts - dq[0].ts) > window:
            attempts -= dq.popleft().repeat_count
        if attempts >= threshold:
            return True
    return False


def eval_rule2_episodes(
    events: list[Event],
    threshold: int = 5,
    window: int = 60,
    episode_gap: int = 300,
) -> list[Episode]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        by_ip[ev.ip].append(ev)

    closed: list[Episode] = []
    for ip, ip_events in by_ip.items():
        # Option B: group by <= episode_gap first, then keep groups hitting threshold in window
        groups: list[list[Event]] = [[ip_events[0]]]
        for ev in ip_events[1:]:
            if (ev.ts - groups[-1][-1].ts) <= episode_gap:
                groups[-1].append(ev)
            else:
                groups.append([ev])

        for grp in groups:
            if _has_burst(grp, threshold, window):
                closed.append(
                    Episode(
                        key=ip,
                        first_seen=grp[0].ts,
                        last_seen=grp[-1].ts,
                        count=sum(e.repeat_count for e in grp),
                        rows=len(grp),
                        users={e.user for e in grp},
                        ips={ip},
                    )
                )

    closed.sort(key=lambda ep: ep.first_seen)
    return closed


def eval_rule3_episodes(
    events: list[Event],
    threshold: int = 10,
    min_ips: int = 3,
    window: int = 60,
    episode_gap: int = 300,
    max_per_ip: int | None = None,
    max_share: float | None = None,
    exclude_loud: bool = False,
) -> list[Episode]:
    windows: dict[str, deque[Event]] = defaultdict(deque)
    active: dict[str, Episode] = {}
    closed: list[Episode] = []

    for ev in events:
        ep = active.get(ev.host)
        if ep is not None:
            if (ev.ts - ep.last_seen) <= episode_gap:
                ep.last_seen = ev.ts
                ep.count += ev.repeat_count
                ep.rows += 1
                ep.users.add(ev.user)
                ep.ips.add(ev.ip)
                continue
            closed.append(ep)
            del active[ev.host]
            windows[ev.host].clear()

        dq = windows[ev.host]
        dq.append(ev)
        while dq and (ev.ts - dq[0].ts) > window:
            dq.popleft()

        ip_counts: Counter[str] = Counter()
        for e in dq:
            ip_counts[e.ip] += e.repeat_count

        if max_per_ip is not None and exclude_loud:
            ip_counts = Counter(
                {ip: c for ip, c in ip_counts.items() if c < max_per_ip}
            )
            eligible = [e for e in dq if e.ip in ip_counts]
        else:
            eligible = list(dq)

        total_attempts = sum(ip_counts.values())
        if total_attempts < threshold or len(ip_counts) < min_ips:
            continue

        top_count = ip_counts.most_common(1)[0][1]
        if max_per_ip is not None and not exclude_loud and top_count >= max_per_ip:
            continue
        if max_share is not None and (top_count / total_attempts) >= max_share:
            continue

        active[ev.host] = Episode(
            key=ev.host,
            first_seen=eligible[0].ts,
            last_seen=eligible[-1].ts,
            count=total_attempts,
            rows=len(eligible),
            users={e.user for e in eligible},
            ips=set(ip_counts),
        )
        dq.clear()

    closed.extend(active.values())
    closed.sort(key=lambda ep: ep.first_seen)
    return closed


def main() -> None:
    events = parse_failures(Path(sys.argv[1]))
    direct = sum(1 for e in events if not e.repeated)
    repeated = sum(1 for e in events if e.repeated)
    total_attempts = sum(e.repeat_count for e in events)
    print(
        f"Total parsed Failed password rows: {len(events)} "
        f"({direct} direct + {repeated} repeated) | Total attempts: {total_attempts}"
    )
    print(
        f"Unique IPs: {len({e.ip for e in events})}, "
        f"Unique hosts: {len({e.host for e in events})}\n"
    )

    # 1. Failures-per-IP-per-minute distribution (by attempts)
    per_ip_min: Counter[tuple[str, int]] = Counter()
    for e in events:
        per_ip_min[(e.ip, e.ts // 60)] += e.repeat_count
    counts = sorted(per_ip_min.values())
    hist = Counter(counts)

    def pct(q: float) -> int:
        return counts[min(len(counts) - 1, int(len(counts) * q))]

    print("=== Failures per IP per minute (1-min buckets, attempts) ===")
    for k in sorted(hist):
        print(f"  {k:2d} failures/min : {hist[k]:4d} IP-minute buckets")
    print(
        f"  Summary -> n={len(counts)} buckets | "
        f"p50={pct(0.50)} p90={pct(0.90)} p95={pct(0.95)} p99={pct(0.99)} max={counts[-1]}\n"
    )

    # 2. Rule 2 episodes (Option B + attempts)
    r2 = eval_rule2_episodes(events, threshold=5, window=60, episode_gap=300)
    print(
        f"=== Rule 2 episodes (Option B, >=5 attempts / 60s per IP, 300s gap): {len(r2)} alerts ==="
    )
    for ep in r2:
        print(
            f"  {fmt_utc(ep.first_seen)} -> {fmt_utc(ep.last_seen)}  "
            f"ip={ep.key:<15}  fails={ep.count:3d}  rows={ep.rows:3d}  "
            f"users={len(ep.users):2d}  {ep.mitre}"
        )

    # 3. Rule 3 comparison
    print("\n=== Rule 3 episodes (>=10 attempts / 60s, >=3 IPs, 300s gap) ===")
    configs = [
        ("Unconstrained (>=3 IPs)", dict(max_per_ip=None, max_share=None)),
        (
            "Option A: cancel window if any IP >= 5",
            dict(max_per_ip=5, max_share=None, exclude_loud=False),
        ),
        (
            "Option B: exclude loud IPs (>= 5) from count",
            dict(max_per_ip=5, max_share=None, exclude_loud=True),
        ),
        ("Option C: max_single_ip_share < 0.50", dict(max_per_ip=None, max_share=0.50)),
    ]
    for label, kwargs in configs:
        r3 = eval_rule3_episodes(
            events, threshold=10, min_ips=3, window=60, episode_gap=300, **kwargs
        )
        print(f"  {label}: {len(r3)} alerts")
        for ep in r3:
            print(
                f"    {fmt_utc(ep.first_seen)} -> {fmt_utc(ep.last_seen)}  "
                f"host={ep.key}  fails={ep.count}  rows={ep.rows}  "
                f"ips={len(ep.ips)}  {ep.mitre}"
            )


if __name__ == "__main__":
    main()
