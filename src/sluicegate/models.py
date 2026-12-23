import ipaddress
import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

INT64_MAX = 2**63 - 1
_UTC_ISO_RE = re.compile(r"^\d{4}\-\d{2}\-\d{2}T\d{2}\:\d{2}\:\d{2}Z$")


class SshEvent(BaseModel):
    model_config = ConfigDict(
        validate_by_name=True, validate_by_alias=True, frozen=True
    )

    event_id: str = Field(alias="event.id")
    timestamp: str | None = Field(default=None, alias="@timestamp")
    event_created: str = Field(alias="event.created")
    event_kind: Literal["event"] = Field(default="event", alias="event.kind")
    event_dataset: Literal["system.auth"] = Field(
        default="system.auth", alias="event.dataset"
    )
    event_category: list[str] | None = Field(default=None, alias="event.category")
    event_action: Literal["ssh_login", "unknown"] = Field(alias="event.action")
    event_outcome: Literal["success", "failure", "unknown"] = Field(
        alias="event.outcome"
    )
    host_name: str | None = Field(default=None, alias="host.name")
    process_pid: int | None = Field(
        default=None, alias="process.pid", ge=1, le=INT64_MAX
    )
    user_name: str | None = Field(default=None, alias="user.name")
    source_ip: str | None = Field(default=None, alias="source.ip")
    source_port: int | None = Field(default=None, alias="source.port", ge=1, le=65535)
    network_protocol: Literal["ssh"] | None = Field(
        default=None, alias="network.protocol"
    )
    auth_method: Literal["password", "publickey", "keyboard-interactive"] | None = (
        Field(default=None, alias="system.auth.ssh.method")
    )
    repeat_count: int | None = Field(
        default=None, alias="sluicegate.ssh.repeat_count", ge=1, le=INT64_MAX
    )
    tags: list[str] = Field(default_factory=list, alias="tags")
    event_original: str = Field(alias="event.original")
    log_file_path: str = Field(alias="log.file.path")
    log_line_number: int = Field(alias="sluicegate.log.line_number", ge=1)

    @field_validator("timestamp", "event_created")
    @classmethod
    def check_utc_iso(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if not _UTC_ISO_RE.match(v):
            raise ValueError(f"Expected %Y-%m-%dT%H:%M:%SZ, got {v!r}")
        datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ")
        return v

    @field_validator("source_ip")
    @classmethod
    def check_ip_address(cls, ip: str | None) -> str | None:
        if ip is None:
            return None
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError(f"{ip} is not a valid ip")
        return ip
