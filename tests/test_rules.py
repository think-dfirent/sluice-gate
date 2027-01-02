"""Rule loader: a broken or misnamed rule file must fail loudly, never be skipped."""

from pathlib import Path

import pytest
from conftest import DETECTIONS_DIR

from sluicegate.rules import RuleError, load_rules

RULE = "ssh_brute_force_attempt"
KNOWN_RULES = {
    "ssh_brute_force_attempt",
    "ssh_brute_force_success",
    "ssh_distributed_brute_force",
}


@pytest.fixture
def rule_dir(tmp_path: Path) -> Path:
    for suffix in (".sql", ".yml"):
        text = (DETECTIONS_DIR / f"{RULE}{suffix}").read_text(encoding="utf-8")
        (tmp_path / f"{RULE}{suffix}").write_text(text, encoding="utf-8")
    return tmp_path


def test_packaged_rules_load_and_have_known_ids() -> None:
    rules = {rule.id: rule for rule in load_rules()}

    # Catches a misnamed rule while tests for unwritten rules still skip.
    assert set(rules) <= KNOWN_RULES
    assert rules[RULE].event_severity == 40
    assert rules[RULE].severity == "medium"
    assert rules[RULE].tracking_key_col == "source.ip"


@pytest.mark.parametrize("suffix", [".sql", ".yml"])
def test_half_a_rule_is_an_error(rule_dir: Path, suffix: str) -> None:
    (rule_dir / f"{RULE}{suffix}").unlink()

    with pytest.raises(RuleError, match="is missing"):
        load_rules(rule_dir)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (f"id: {RULE}", "id: another_rule"),
        ("severity: 40", "severity: 400"),
        ("severity: 40", "severity: '40'"),
        ("severity: 40", "severty: 40"),
        ("  - T1110.001", "  - T11110.001"),
        ("name: ", "name: a: "),
    ],
)
def test_invalid_metadata_is_an_error(rule_dir: Path, old: str, new: str) -> None:
    path = rule_dir / f"{RULE}.yml"
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")

    with pytest.raises(RuleError, match=path.name):
        load_rules(rule_dir)
