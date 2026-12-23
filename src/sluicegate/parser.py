import hashlib
import ipaddress
import json
import re
from typing import Any, Literal

from sluicegate.models import INT64_MAX, SshEvent
from sluicegate.timestamps import YearResolver

ENVELOPE = re.compile(
    r"""^(?P<timestamp>\w{3}\s+\d{1,2}\s\d{2}\:\d{2}\:\d{2})\s
(?P<host_name>\S+)\s
(?P<service_name>sshd)\[(?P<process_pid>[0-9]+)\]\:\s
(?P<message>.*)$""",
    re.VERBOSE,
)

MESSAGE = re.compile(
    r"""
    ^(?P<event_outcome>Accepted|Failed)\s
    (?P<auth_method>\S+)\s
    for\s(?P<invalid_user>invalid\suser\s)?(?P<user_name>.*)\s
    from\s(?P<source_ip>\S+)\s
    port\s(?P<source_port>\d+)\s
    ssh2(?::\s.*)?$
""",
    re.VERBOSE,
)
REPEAT_MESSAGE = re.compile(
    r"^message repeated (?P<repeat_count>\d+) times: \[\s*(?P<inner_msg>.*?)\]$",
)

EVENT_OUTCOME = Literal["success", "failure", "unknown"]
AUTH_METHOD = Literal["password", "publickey", "keyboard-interactive"]

OUTCOME_MAP: dict[str, EVENT_OUTCOME] = {
    "Accepted": "success",
    "Failed": "failure",
}
METHOD_MAP: dict[str, AUTH_METHOD] = {
    "password": "password",
    "publickey": "publickey",
    "keyboard-interactive/pam": "keyboard-interactive",
    "keyboard-interactive": "keyboard-interactive",
}


def parse_header(line: str) -> dict[str, Any] | None:
    match = ENVELOPE.search(line)
    if not match:
        return None
    return match.groupdict()


def parse_message(message: str) -> tuple[dict[str, Any], int | None] | None:
    repeat_message = REPEAT_MESSAGE.search(message.strip())
    repeat_count = None
    if repeat_message:
        message = repeat_message.group("inner_msg")
        repeat_count = _parse_int_in_range(
            repeat_message.group("repeat_count"), 1, INT64_MAX
        )
        if repeat_count is None:
            return None
    match = MESSAGE.search(message)
    if not match:
        return None
    return match.groupdict(), repeat_count


def compute_event_id(log_file_path: str, line_number: int, event_original: str) -> str:
    payload = json.dumps([log_file_path, line_number, event_original])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _parse_int_in_range(raw: str, low: int, high: int) -> int | None:
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if low <= value <= high else None


def parse_line(
    line: str, line_number: int, file_path: str, created: str, resolver: YearResolver
) -> SshEvent:
    original = line.removesuffix("\n").removesuffix("\r")
    event_id = compute_event_id(file_path, line_number, original)
    default_event = {
        "event_id": event_id,
        "event_created": created,
        "event_kind": "event",
        "event_dataset": "system.auth",
        "event_original": original,
        "log_file_path": file_path,
        "log_line_number": line_number,
    }

    def fail() -> SshEvent:
        return SshEvent(
            **default_event,
            event_action="unknown",
            event_outcome="unknown",
            tags=["_parse_failure"],
        )

    event = parse_header(original)
    if not event:
        return fail()
    process_id = _parse_int_in_range(event["process_pid"], 1, INT64_MAX)
    if process_id is None:
        return fail()

    try:
        timestamp = resolver.resolve(event["timestamp"])
    except ValueError:
        return fail()

    def unparsed() -> SshEvent:
        return SshEvent(
            **default_event,
            timestamp=timestamp,
            event_action="unknown",
            event_outcome="unknown",
            host_name=event["host_name"],
            process_pid=event["process_pid"],
            tags=["_unparsed"],
        )

    parsed = parse_message(event["message"])
    if parsed is None:
        return unparsed()

    message, repeat_count = parsed
    event_outcome = OUTCOME_MAP.get(message["event_outcome"], "unknown")
    auth_method = METHOD_MAP.get(message["auth_method"], None)
    source_port = _parse_int_in_range(message["source_port"], 1, 65535)
    if (
        event_outcome == "unknown"
        or auth_method is None
        or source_port is None
    ):
        return unparsed()

    tags: list[str] = []
    if message["invalid_user"]:
        tags.append("invalid_user")

    user_name = message["user_name"]
    if any(ch.isspace() for ch in user_name) or "[" in user_name:
        tags.append("suspicious_username")

    try:
        ipaddress.ip_address(message["source_ip"])
    except ValueError:
        return unparsed()

    return SshEvent(
        **default_event,
        timestamp=timestamp,
        event_category=["authentication"],
        event_action="ssh_login",
        event_outcome=event_outcome,
        host_name=event["host_name"],
        process_pid=process_id,
        user_name=message["user_name"],
        source_ip=message["source_ip"],
        source_port=source_port,
        network_protocol="ssh",
        auth_method=auth_method,
        repeat_count=repeat_count,
        tags=tags,
    )
