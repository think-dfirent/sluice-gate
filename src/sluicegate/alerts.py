from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Alert(BaseModel):
    model_config = ConfigDict(
        validate_by_name=True, validate_by_alias=True, frozen=True
    )
    schema_version: str = Field(default="1.0")
    event_id: str = Field(alias="event.id")
    event_kind: Literal["alert"] = Field(default="alert", alias="event.kind")
    event_created: str = Field(alias="event.created")
    event_severity: int = Field(alias="event.severity")
    sluicegate_severity: Literal["low", "medium", "high", "critical"] = Field(
        alias="sluicegate.severity"
    )
    rule_id: str = Field(alias="rule.id")
    rule_name: str = Field(alias="rule.name")
    threat_technique_id: list[str] = Field(alias="threat.technique.id")
    sluicegate_tracking_key: str = Field(alias="sluicegate.tracking_key")
    source_ip: str | None = Field(default=None, alias="source.ip")
    related_ip: list[str] = Field(alias="related.ip")
    host_name: str | None = Field(default=None, alias="host.name")
    related_hosts: list[str] = Field(alias="related.hosts")
    event_start: str = Field(alias="event.start")
    event_end: str = Field(alias="event.end")
    sluicegate_failure_count: int = Field(alias="sluicegate.failure_count")
    sluicegate_users_tried: list[str] = Field(alias="sluicegate.users_tried")
    sluicegate_users_tried_count: int = Field(alias="sluicegate.users_tried_count")
    sluicegate_evidence_event_ids: list[str] = Field(
        alias="sluicegate.evidence_event_ids"
    )
    sluicegate_evidence_event_count: int = Field(
        alias="sluicegate.evidence_event_count"
    )
    sluicegate_success: dict[str, Any] | None = Field(
        default=None, alias="sluicegate.success"
    )
    sluicegate_enrichment: dict[str, Any] = Field(
        default_factory=dict, alias="sluicegate.enrichment"
    )
