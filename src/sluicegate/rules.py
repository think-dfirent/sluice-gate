"""Load detection rules: one .sql file (logic) plus one .yml file (meaning) per rule."""

from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Annotated

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sluicegate.detect import RuleMeta

TextList = Annotated[list[str], Field(min_length=1)]


class RuleError(Exception):
    """Raised when a rule file is missing, misnamed or invalid."""


class RuleTests(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fires: TextList
    silent: TextList


class RuleFile(BaseModel):
    """The .yml contract. extra="forbid" turns a misspelled key into an error."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    severity: int = Field(ge=0, le=100, strict=True)
    data_source: str
    tracking_key: str  # the SQL output column that names the tracked entity
    techniques: list[Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]]
    description: str
    false_positives: TextList
    tuning: TextList
    triage: TextList
    tests: RuleTests


def _load_rule(yml: Traversable, sql: str) -> RuleMeta:
    try:
        rule = RuleFile.model_validate(yaml.safe_load(yml.read_text(encoding="utf-8")))
    except (yaml.YAMLError, ValidationError) as exc:
        raise RuleError(f"{yml.name} is invalid: {exc}") from exc
    if f"{rule.id}.yml" != yml.name:
        raise RuleError(f"{yml.name} has id {rule.id!r}; they must match")
    return RuleMeta(
        id=rule.id,
        name=rule.name,
        event_severity=rule.severity,
        sql=sql,
        tracking_key_col=rule.tracking_key,
    )


def load_rules(directory: Path | None = None) -> list[RuleMeta]:
    """Return every rule in `directory` (default: the packaged ones), sorted by id."""
    # importlib.resources also finds the files when the package is installed.
    root = files("sluicegate") / "detections" if directory is None else directory
    by_name = {f.name: f for f in root.iterdir() if f.name.endswith((".sql", ".yml"))}
    rules: list[RuleMeta] = []
    for rule_id in sorted({name.rsplit(".", 1)[0] for name in by_name}):
        for suffix in (".sql", ".yml"):
            # Skipping half a rule would be a silent detection gap.
            if rule_id + suffix not in by_name:
                raise RuleError(f"{rule_id}{suffix} is missing")
        sql = by_name[f"{rule_id}.sql"].read_text(encoding="utf-8")
        rules.append(_load_rule(by_name[f"{rule_id}.yml"], sql))
    return rules
