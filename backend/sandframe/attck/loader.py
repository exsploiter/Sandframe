"""YAML rule loader for ATT&CK detection rules — hot-reloadable."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sandframe.config import ATTCK_RULES_DIR


@dataclass
class AttckRule:
    """A single ATT&CK detection rule loaded from YAML."""
    technique_id: str
    technique_name: str
    description: str = ""
    confidence: str = "medium"  # high | medium | low
    conditions: list[dict[str, Any]] = field(default_factory=list)
    source_file: str = ""


def load_rules(rules_dir: Path | None = None) -> list[AttckRule]:
    """Load all YAML detection rules from the rules directory."""
    directory = rules_dir or ATTCK_RULES_DIR
    rules: list[AttckRule] = []

    if not directory.exists():
        return rules

    for yaml_file in sorted(directory.glob("*.yaml")):
        try:
            with open(yaml_file, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)

            if not data or not isinstance(data, dict):
                continue

            # Support multiple rules per file
            rule_list = data.get("rules", [data])
            for rule_data in rule_list:
                rules.append(AttckRule(
                    technique_id=rule_data.get("technique_id", ""),
                    technique_name=rule_data.get("technique_name", ""),
                    description=rule_data.get("description", ""),
                    confidence=rule_data.get("confidence", "medium"),
                    conditions=rule_data.get("conditions", []),
                    source_file=yaml_file.name,
                ))
        except Exception:
            continue

    return rules
