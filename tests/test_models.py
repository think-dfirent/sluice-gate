from typing import Any

import pytest
from pydantic import ValidationError

from sluicegate.models import SshEvent

EXPECTED_ECS_KEYS = {
    "event.id",
    "@timestamp",
    "event.created",
    "event.kind",
    "event.dataset",
    "event.category",
    "event.action",
    "event.outcome",
    "host.name",
    "process.pid",
    "user.name",
    "source.ip",
    "source.port",
    "network.protocol",
    "system.auth.ssh.method",
    "sluicegate.ssh.repeat_count",
    "tags",
    "event.original",
    "log.file.path",
    "sluicegate.log.line_number",
}

NULLABLE_ECS_KEYS = {
    "@timestamp",
    "event.category",
    "host.name",
    "process.pid",
    "user.name",
    "source.ip",
    "source.port",
    "network.protocol",
    "system.auth.ssh.method",
    "sluicegate.ssh.repeat_count",
}

BASE_REQUIRED: dict[str, Any] = {
    "event_id": "a" * 64,
    "event_created": "2026-12-18T00:00:00Z",
    "event_action": "unknown",
    "event_outcome": "unknown",
    "event_original": "Dec 10 06:55:48 LabSZ sshd[242]....",
    "log_file_path": "/sample/OpenSSH_2k.log",
    "log_line_number": 1,
}


def test_minimal_catchall_defaults_and_all_20_keys() -> None:
    """Minimal construction fills defaults and dumps all 20 flat dotted ECS keys."""
    event = SshEvent(**BASE_REQUIRED)
    dumped = event.model_dump(by_alias=True)

    assert set(dumped.keys()) == EXPECTED_ECS_KEYS
    assert dumped["event.kind"] == "event"
    assert dumped["event.dataset"] == "system.auth"
    assert dumped["tags"] == []
    for key in NULLABLE_ECS_KEYS:
        assert dumped[key] is None


def test_full_auth_event_dumps_to_ecs_aliases() -> None:
    """Constructing by Python attribute names serializes to flat dotted ECS keys."""
    raw = (
        "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user "
        "webmaster from 173.234.31.186 port 38926 ssh2"
    )
    event = SshEvent(
        event_id="b" * 64,
        timestamp="2026-12-10T06:55:48Z",
        event_created="2026-12-18T00:00:00Z",
        event_category=["authentication"],
        event_action="ssh_login",
        event_outcome="failure",
        host_name="LabSZ",
        process_pid=24200,
        user_name="webmaster",
        source_ip="173.234.31.186",
        source_port=38926,
        network_protocol="ssh",
        auth_method="password",
        repeat_count=3,
        tags=["invalid_user"],
        event_original=raw,
        log_file_path="/data/OpenSSH_2k.log",
        log_line_number=6,
    )

    assert event.model_dump(by_alias=True) == {
        "event.id": "b" * 64,
        "@timestamp": "2026-12-10T06:55:48Z",
        "event.created": "2026-12-18T00:00:00Z",
        "event.kind": "event",
        "event.dataset": "system.auth",
        "event.category": ["authentication"],
        "event.action": "ssh_login",
        "event.outcome": "failure",
        "host.name": "LabSZ",
        "process.pid": 24200,
        "user.name": "webmaster",
        "source.ip": "173.234.31.186",
        "source.port": 38926,
        "network.protocol": "ssh",
        "system.auth.ssh.method": "password",
        "sluicegate.ssh.repeat_count": 3,
        "tags": ["invalid_user"],
        "event.original": raw,
        "log.file.path": "/data/OpenSSH_2k.log",
        "sluicegate.log.line_number": 6,
    }


def test_construct_by_ecs_alias() -> None:
    """validate_by_alias=True allows loading directly from flat ECS dicts."""
    payload = {
        "event.id": "c" * 64,
        "@timestamp": "2026-12-10T06:55:48Z",
        "event.created": "2026-12-18T00:00:00Z",
        "event.action": "ssh_login",
        "event.outcome": "success",
        "source.ip": "10.0.0.5",
        "source.port": 50022,
        "system.auth.ssh.method": "publickey",
        "event.original": "Dec 10 06:55:48 LabSZ sshd[1]: Accepted publickey ...",
        "log.file.path": "/data/OpenSSH_2k.log",
        "sluicegate.log.line_number": 10,
    }
    event = SshEvent.model_validate(payload)

    assert event.timestamp == "2026-12-10T06:55:48Z"
    assert event.source_ip == "10.0.0.5"
    assert event.auth_method == "publickey"
    assert event.log_line_number == 10


@pytest.mark.parametrize("missing_field", list(BASE_REQUIRED.keys()))
def test_missing_required_field_raises(missing_field: str) -> None:
    data = {k: v for k, v in BASE_REQUIRED.items() if k != missing_field}
    with pytest.raises(ValidationError):
        SshEvent(**data)


@pytest.mark.parametrize(
    "non_null_field",
    [
        "event_id",
        "event_created",
        "event_kind",
        "event_dataset",
        "event_action",
        "event_outcome",
        "tags",
        "event_original",
        "log_file_path",
        "log_line_number",
    ],
)
def test_none_on_always_non_null_field_raises(non_null_field: str) -> None:
    with pytest.raises(ValidationError):
        SshEvent(**{**BASE_REQUIRED, non_null_field: None})


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        pytest.param("event_kind", "alert", id="bad_event_kind"),
        pytest.param("event_dataset", "nginx.access", id="bad_event_dataset"),
        pytest.param("event_action", "sudo", id="bad_event_action"),
        pytest.param("event_outcome", "maybe", id="bad_event_outcome"),
    ],
)
def test_invalid_literal_values_raise(field: str, bad_value: str) -> None:
    with pytest.raises(ValidationError):
        SshEvent(**{**BASE_REQUIRED, field: bad_value})


def test_model_is_frozen() -> None:
    event = SshEvent(**BASE_REQUIRED)
    with pytest.raises(ValidationError):
        event.event_outcome = "success"  # type: ignore[misc]


def test_tags_default_is_not_shared() -> None:
    first = SshEvent(**BASE_REQUIRED)
    second = SshEvent(**BASE_REQUIRED)
    assert first.tags is not second.tags


@pytest.mark.parametrize(
    "int_field",
    ["process_pid", "source_port", "repeat_count", "log_line_number"],
)
def test_non_integer_value_raises(int_field: str) -> None:
    with pytest.raises(ValidationError):
        SshEvent(**{**BASE_REQUIRED, int_field: "not-an-int"})


BAD_TIMESTAMPS = [
    pytest.param("2026-12-10T06:55:48.123456Z", id="fractional_seconds"),
    pytest.param("2026-12-10T06:55:48+00:00", id="offset_instead_of_Z"),
    pytest.param("2026-12-10T06:55:48", id="missing_Z"),
    pytest.param("2026-12-10 06:55:48Z", id="space_instead_of_T"),
    pytest.param("2026-02-30T00:00:00Z", id="invalid_calendar_date"),
    pytest.param("Dec 10 06:55:48", id="raw_bsd_syslog_stamp"),
]


@pytest.mark.parametrize("bad_ts", BAD_TIMESTAMPS)
def test_invalid_event_created_timestamp_raises(bad_ts: str) -> None:
    with pytest.raises(ValidationError):
        SshEvent(**{**BASE_REQUIRED, "event_created": bad_ts})


@pytest.mark.parametrize("bad_ts", BAD_TIMESTAMPS)
def test_invalid_at_timestamp_raises(bad_ts: str) -> None:
    with pytest.raises(ValidationError):
        SshEvent(**{**BASE_REQUIRED, "timestamp": bad_ts})


@pytest.mark.parametrize(
    "valid_ip",
    [
        pytest.param("173.234.31.186", id="ipv4"),
        pytest.param("2001:db8::1", id="ipv6"),
    ],
)
def test_valid_source_ip_accepted(valid_ip: str) -> None:
    event = SshEvent(**{**BASE_REQUIRED, "source_ip": valid_ip})
    assert event.source_ip == valid_ip


@pytest.mark.parametrize(
    "bad_ip",
    [
        pytest.param("999.999.999.999", id="out_of_range_ipv4"),
        pytest.param("not-an-ip", id="arbitrary_string"),
        pytest.param("1.2.3.4/24", id="cidr_notation"),
    ],
)
def test_invalid_source_ip_raises(bad_ip: str) -> None:
    with pytest.raises(ValidationError):
        SshEvent(**{**BASE_REQUIRED, "source_ip": bad_ip})
