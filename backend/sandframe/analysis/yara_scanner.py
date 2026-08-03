"""YARA rule scanner — scans files against a configurable rules directory."""

from pathlib import Path
from typing import Any

from sandframe.config import YARA_RULES_DIR


def scan_with_yara(file_path: Path) -> list[dict[str, Any]]:
    """Scan a file against all .yar/.yara rules in the configured directory."""
    try:
        import yara
    except ImportError:
        return [{"error": "yara-python not installed"}]

    rule_files = list(YARA_RULES_DIR.glob("*.yar")) + list(YARA_RULES_DIR.glob("*.yara"))
    if not rule_files:
        return []

    matches_all: list[dict[str, Any]] = []

    for rule_file in rule_files:
        try:
            rules = yara.compile(filepath=str(rule_file))
            matches = rules.match(str(file_path))
            for m in matches:
                matches_all.append({
                    "rule": m.rule,
                    "namespace": m.namespace,
                    "tags": list(m.tags),
                    "meta": dict(m.meta) if m.meta else {},
                    "source_file": rule_file.name,
                })
        except Exception as e:
            matches_all.append({"rule": rule_file.name, "error": str(e)})

    return matches_all
