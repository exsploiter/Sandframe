"""ATT&CK mapping engine — rule-based classifier over normalized events."""

from __future__ import annotations

import re
from typing import Any

from sandframe.attck.loader import AttckRule, load_rules
from sandframe.normalization.schema import NormalizedEvent


class AttckEngine:
    """Evaluates normalized events against loaded YAML detection rules."""

    def __init__(self):
        self.rules: list[AttckRule] = load_rules()

    def reload(self):
        """Hot-reload rules from disk."""
        self.rules = load_rules()

    def evaluate(self, events: list[NormalizedEvent]) -> list[dict[str, Any]]:
        """Run all rules against the event stream. Returns deduplicated list of technique matches."""
        tech_map: dict[str, dict[str, Any]] = {}
        conf_rank = {"low": 1, "medium": 2, "high": 3}

        for rule in self.rules:
            triggering_ids = self._match_rule(rule, events)
            if triggering_ids:
                tid = rule.technique_id
                if tid not in tech_map:
                    tech_map[tid] = {
                        "technique_id": tid,
                        "name": rule.technique_name,
                        "confidence": rule.confidence,
                        "description": rule.description,
                        "triggering_event_ids": set(triggering_ids),
                    }
                else:
                    existing = tech_map[tid]
                    existing["triggering_event_ids"].update(triggering_ids)
                    if conf_rank.get(rule.confidence, 1) > conf_rank.get(existing["confidence"], 1):
                        existing["confidence"] = rule.confidence
                        existing["name"] = rule.technique_name
                        existing["description"] = rule.description

        matches = []
        for tech in tech_map.values():
            tech_copy = tech.copy()
            tech_copy["triggering_event_ids"] = list(sorted(tech_copy["triggering_event_ids"]))
            matches.append(tech_copy)

        return matches

    def _match_rule(self, rule: AttckRule, events: list[NormalizedEvent]) -> list[str]:
        """Check if a rule matches any events. Return triggering event IDs."""
        triggering: list[str] = []

        for event in events:
            if self._event_matches_conditions(rule, event):
                triggering.append(event.event_id)

        return triggering

    def _event_matches_conditions(self, rule: AttckRule, event: NormalizedEvent) -> bool:
        """Check if a single event satisfies a rule's conditions."""
        for cond in rule.conditions:
            field = cond.get("field", "")
            operator = cond.get("operator", "equals")
            value = cond.get("value", "")

            actual = self._extract_field(event, field)
            if actual is None:
                return False

            if not self._compare(actual, operator, value):
                return False

        return True

    def _extract_field(self, event: NormalizedEvent, field: str) -> Any | None:
        """Extract a field value from a normalized event using dot notation."""
        parts = field.split(".")
        obj: Any = event

        for part in parts:
            if isinstance(obj, dict):
                obj = obj.get(part)
            elif hasattr(obj, part):
                obj = getattr(obj, part)
            elif hasattr(obj, "model_dump"):
                d = obj.model_dump()
                obj = d.get(part)
            else:
                return None

            if obj is None:
                return None

        return obj

    def _compare(self, actual: Any, operator: str, expected: Any) -> bool:
        """Compare values using the specified operator."""
        if hasattr(actual, "value"):
            actual = actual.value
        if hasattr(expected, "value"):
            expected = expected.value

        actual_str = str(actual).lower()
        expected_str = str(expected).lower()

        if operator == "equals":
            return actual_str == expected_str
        elif operator == "contains":
            return expected_str in actual_str
        elif operator == "regex":
            return bool(re.search(expected_str, actual_str, re.IGNORECASE))
        elif operator == "in":
            if isinstance(expected, list):
                return actual_str in [str(v).lower() for v in expected]
            return actual_str in expected_str
        elif operator == "gt":
            try:
                return float(actual) > float(expected)
            except (ValueError, TypeError):
                return False
        elif operator == "not_equals":
            return actual_str != expected_str
        else:
            return actual_str == expected_str
