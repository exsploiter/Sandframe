"""Verdict scorer — computes 0–100 score from analysis results."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from sandframe.config import SCORING_WEIGHTS_PATH

# Default weights (overridden by scoring_weights.yaml if present)
DEFAULT_WEIGHTS = {
    "yara_hit": 15,           # Per YARA rule match
    "yara_max": 40,           # Cap for YARA contribution
    "packed_flag": 10,        # Entropy > 7.2 flag
    "attck_technique_high": 12,  # Per high-confidence ATT&CK technique
    "attck_technique_medium": 7, # Per medium-confidence technique
    "attck_technique_low": 3,    # Per low-confidence technique
    "attck_max": 50,          # Cap for ATT&CK contribution
    "network_ioc_domain": 5,  # Per suspicious domain
    "network_ioc_ip": 5,      # Per suspicious IP
    "network_max": 30,        # Cap for network contribution
    "suricata_alert_high": 10,
    "suricata_alert_medium": 5,
    "suricata_max": 25,
}


def _load_weights() -> dict[str, int | float]:
    """Load scoring weights from YAML, falling back to defaults."""
    try:
        if SCORING_WEIGHTS_PATH.exists():
            with open(SCORING_WEIGHTS_PATH, "r") as f:
                data = yaml.safe_load(f)
            if isinstance(data, dict):
                merged = {**DEFAULT_WEIGHTS, **data}
                return merged
    except Exception:
        pass
    return DEFAULT_WEIGHTS.copy()


def compute_verdict(
    static_analysis: dict[str, Any],
    attck_techniques: list[dict[str, Any]],
    network_iocs: dict[str, Any],
    suricata_alerts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute verdict score (0–100) and label from all analysis results."""
    w = _load_weights()
    breakdown: dict[str, float] = {}

    # YARA contribution
    yara_matches = static_analysis.get("yara_matches", [])
    yara_score = min(len(yara_matches) * w["yara_hit"], w["yara_max"])
    breakdown["yara"] = yara_score

    # Packing flag
    packed_score = w["packed_flag"] if static_analysis.get("packed_suspected", False) else 0
    breakdown["packing"] = packed_score

    # ATT&CK technique contribution
    attck_score = 0
    for tech in attck_techniques:
        conf = tech.get("confidence", "medium")
        if conf == "high":
            attck_score += w["attck_technique_high"]
        elif conf == "medium":
            attck_score += w["attck_technique_medium"]
        else:
            attck_score += w["attck_technique_low"]
    attck_score = min(attck_score, w["attck_max"])
    breakdown["attck"] = attck_score

    # Network IOC contribution
    domains = network_iocs.get("domains", [])
    ips = network_iocs.get("ips", [])
    net_score = min(
        len(domains) * w["network_ioc_domain"] + len(ips) * w["network_ioc_ip"],
        w["network_max"],
    )
    breakdown["network"] = net_score

    # Suricata contribution
    suri_score = 0
    for alert in suricata_alerts:
        sev = alert.get("severity", 3)
        if sev <= 1:
            suri_score += w["suricata_alert_high"]
        else:
            suri_score += w["suricata_alert_medium"]
    suri_score = min(suri_score, w["suricata_max"])
    breakdown["suricata"] = suri_score

    total = min(int(yara_score + packed_score + attck_score + net_score + suri_score), 100)

    # Label
    if total >= 70:
        label = "malicious"
    elif total >= 30:
        label = "suspicious"
    else:
        label = "benign"

    return {
        "score": total,
        "label": label,
        "scoring_breakdown": breakdown,
    }
