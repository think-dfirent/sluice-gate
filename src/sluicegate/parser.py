import hashlib
import ipaddress
import json
import re
from typing import Any, Literal

from sluicegate.models import SshEvent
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
    match = ENVELOPE.search(line.rstrip("\r\n"))
    if not match:
        return None
    return match.groupdict()


def parse_message(message: str) -> tuple[dict[str, Any], int | None] | None:
    repeat_message = REPEAT_MESSAGE.search(message.strip())
    repeat_count = None
    if repeat_message:
        message = repeat_message.group("inner_msg")
        repeat_count = int(repeat_message.group("repeat_count"))
    match = MESSAGE.search(message)
    if not match:
        return None
    return match.groupdict(), repeat_count


def compute_event_id(log_file_path: str, line_number: int, event_original: str) -> str:
    payload = json.dumps([log_file_path, line_number, event_original])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def parse_line(
    line: str, line_number: int, file_path: str, created: str, resolver: YearResolver
) -> SshEvent:
    event_id = compute_event_id(file_path, line_number, line.rstrip("\r\n"))
    default_event = {
        "event_id": event_id,
        "event_created": created,
        "event_kind": "event",
        "event_dataset": "system.auth",
        "event_original": line.rstrip("\r\n"),
        "log_file_path": file_path,
        "log_line_number": line_number,
    }
    tags: list[str] = []
    event = parse_header(line)
    if not event:
        return SshEvent(
            **default_event,
            event_action="unknown",
            event_outcome="unknown",
            tags=["_parse_failure"],
        )
    try:
        timestamp = resolver.resolve(event["timestamp"])
    except ValueError:
        return SshEvent(
            **default_event,
            event_action="unknown",
            event_outcome="unknown",
            tags=["_parse_failure"],
        )

    parsed = parse_message(event["message"])
    if parsed is None:
        return SshEvent(
            **default_event,
            timestamp=timestamp,
            event_action="unknown",
            event_outcome="unknown",
            host_name=event["host_name"],
            process_pid=event["process_pid"],
            tags=["_unparsed"],
        )
    message, repeat_count = parsed

    if message["invalid_user"]:
        tags.append("invalid_user")
    user_name = message["user_name"]
    if any(ch.isspace() for ch in user_name) or "[" in user_name:
        tags.append("suspicious_username")
    event_outcome = OUTCOME_MAP.get(message["event_outcome"], "unknown")
    auth_method = METHOD_MAP.get(message["auth_method"], None)
    if event_outcome == "unknown" or auth_method is None:
        return SshEvent(
            **default_event,
            timestamp=timestamp,
            event_action="unknown",
            event_outcome="unknown",
            host_name=event["host_name"],
            process_pid=event["process_pid"],
            tags=["_unparsed"],
        )
    try:
        ipaddress.ip_address(message["source_ip"])
    except ValueError:
        return SshEvent(
            **default_event,
            timestamp=timestamp,
            event_action="unknown",
            event_outcome="unknown",
            host_name=event["host_name"],
            process_pid=event["process_pid"],
            tags=["_unparsed"],
        )
    return SshEvent(
        **default_event,
        timestamp=timestamp,
        event_category=["authentication"],
        event_action="ssh_login",
        event_outcome=event_outcome,
        host_name=event["host_name"],
        process_pid=event["process_pid"],
        user_name=message["user_name"],
        source_ip=message["source_ip"],
        source_port=message["source_port"],
        network_protocol="ssh",
        auth_method=auth_method,
        repeat_count=repeat_count,
        tags=tags,
    )
