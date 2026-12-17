import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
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


@dataclass
class Episode:
    key: str
    first_seen: int
    last_seen: int
    count: int
    users: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)

    @property
    def mitre(self) -> str:
        return "T1110.001" if len(self.users) == 1 else "T1110.003"


def fmt_utc(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        rm = REPEAT_RE.match(body)
        if rm:
            body = rm["inner"]
            repeated = True
        fm = FAILED_PW_RE.match(body)
        if not fm:
            continue
        dt = datetime.strptime(
            f"{year} {hm['mon']} {hm['day']} {hm['time']}", "%Y %b %d %H:%M:%S"
        ).replace(tzinfo=timezone.utc)
        user = fm["user"].strip() or "<empty>"
        events.append(Event(int(dt.timestamp()), hm["host"], fm["ip"], user, repeated))
    events.sort(key=lambda e: e.ts)
    return events


def eval_rule2_episodes(
    events: list[Event],
    threshold: int = 5,
    window: int = 60,
    episode_gap: int = 300,
) -> list[Episode]:
    windows: dict[str, deque[Event]] = defaultdict(deque)
    active: dict[str, Episode] = {}
    closed: list[Episode] = []

    for ev in events:
        ep = active.get(ev.ip)
        if ep is not None:
            if (ev.ts - ep.last_seen) <= episode_gap:
                ep.last_seen = ev.ts
                ep.count += 1
                ep.users.add(ev.user)
                continue
            closed.append(ep)
            del active[ev.ip]
            windows[ev.ip].clear()

        dq = windows[ev.ip]
        dq.append(ev)
        while dq and (ev.ts - dq[0].ts) > window:
            dq.popleft()

        if len(dq) >= threshold:
            active[ev.ip] = Episode(
                key=ev.ip,
                first_seen=dq[0].ts,
                last_seen=dq[-1].ts,
                count=len(dq),
                users={e.user for e in dq},
                ips={ev.ip},
            )
            dq.clear()

    closed.extend(active.values())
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
) -> list[Episode]:
    windows: dict[str, deque[Event]] = defaultdict(deque)
    active: dict[str, Episode] = {}
    closed: list[Episode] = []

    for ev in events:
        ep = active.get(ev.host)
        if ep is not None:
            if (ev.ts - ep.last_seen) <= episode_gap:
                ep.last_seen = ev.ts
                ep.count += 1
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

        ip_counts = Counter(e.ip for e in dq)
        if len(dq) < threshold or len(ip_counts) < min_ips:
            continue
        top_count = ip_counts.most_common(1)[0][1]
        if max_per_ip is not None and top_count >= max_per_ip:
            continue
        if max_share is not None and (top_count / len(dq)) >= max_share:
            continue

        active[ev.host] = Episode(
            key=ev.host,
            first_seen=dq[0].ts,
            last_seen=dq[-1].ts,
            count=len(dq),
            users={e.user for e in dq},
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
    print(
        f"Total parsed Failed password rows: {len(events)} ({direct} direct + {repeated} repeated)"
    )
    print(
        f"Unique IPs: {len({e.ip for e in events})}, Unique hosts: {len({e.host for e in events})}\n"
    )

    # 1. Failures-per-IP-per-minute distribution
    per_ip_min = Counter((e.ip, e.ts // 60) for e in events)
    counts = sorted(per_ip_min.values())
    hist = Counter(counts)

    print("=== Failures per IP per minute (1-min buckets) ===")
    for k in sorted(hist):
        print(f"  {k:2d} failures/min : {hist[k]:4d} IP-minute buckets")
    p = lambda q: counts[min(len(counts) - 1, int(len(counts) * q))]
    print(
        f"  Summary -> n={len(counts)} buckets | "
        f"p50={p(0.50)} p90={p(0.90)} p95={p(0.95)} p99={p(0.99)} max={counts[-1]}\n"
    )

    # 2. Rule 2 episodes (all alerts printed)
    r2 = eval_rule2_episodes(events, threshold=5, window=60, episode_gap=300)
    print(
        f"=== Rule 2 episodes (>=5 / 60s per IP, 300s inactivity gap): {len(r2)} alerts ==="
    )
    for ep in r2:
        print(
            f"  {fmt_utc(ep.first_seen)} -> {fmt_utc(ep.last_seen)}  "
            f"ip={ep.key:<15}  fails={ep.count:3d}  users={len(ep.users):2d}  {ep.mitre}"
        )

    # 3. Rule 3 comparison (baseline vs. redefined non-overlap variants)
    print("\n=== Rule 3 episodes (>=10 / 60s, >=3 IPs, 300s inactivity gap) ===")
    configs = [
        ("Unconstrained (>=3 IPs)", dict(max_per_ip=None, max_share=None)),
        (
            "Option A: max_per_ip < 5 (disjoint from Rule 2)",
            dict(max_per_ip=5, max_share=None),
        ),
        ("Option B: max_single_ip_share < 0.50", dict(max_per_ip=None, max_share=0.50)),
    ]
    for label, kwargs in configs:
        r3 = eval_rule3_episodes(
            events, threshold=10, min_ips=2, window=60, episode_gap=300, **kwargs
        )
        print(f"  {label}: {len(r3)} alerts")
        for ep in r3:
            print(
                f"    {fmt_utc(ep.first_seen)} -> {fmt_utc(ep.last_seen)}  "
                f"host={ep.key}  fails={ep.count}  ips={len(ep.ips)}  {ep.mitre}"
            )


if __name__ == "__main__":
    main()
