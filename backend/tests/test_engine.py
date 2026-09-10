"""Unit and integration tests for Sandframe engine components."""

import tempfile
from pathlib import Path
import pytest

from sandframe.analysis.file_type import detect_file_type
from sandframe.analysis.static_analyzer import shannon_entropy, compute_hashes
from sandframe.normalization.schema import NormalizedEvent, EventType, ProcessInfo
from sandframe.attck.engine import AttckEngine
from sandframe.reporting.scorer import compute_verdict


def test_entropy():
    # Constant data has 0 entropy
    assert shannon_entropy(b"AAAAAAA") == 0.0
    # Random byte sample should have high entropy
    import os
    random_bytes = os.urandom(1000)
    assert shannon_entropy(random_bytes) > 7.0


def test_file_type_detection():
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(b"MZ\x90\x00\x03\x00\x00\x00")
        tmp_path = Path(tmp.name)

    ftype, os_hint = detect_file_type(tmp_path)
    assert os_hint == "windows"
    tmp_path.unlink()


def test_attck_engine_detection():
    engine = AttckEngine()

    # Create mock normalized event triggering LSASS dumping
    event = NormalizedEvent(
        event_id="test-evt-1",
        job_id="test-job-1",
        timestamp="2026-08-03T12:00:00Z",
        source_os="windows",
        event_type=EventType.CREDENTIAL_ACCESS_ATTEMPT,
        process=ProcessInfo(pid=1234, name="mimikatz.exe", command_line="mimikatz.exe sekurlsa::logonpasswords"),
        detail={"target_process": "lsass.exe"},
    )

    matches = engine.evaluate([event])
    tech_ids = [m["technique_id"] for m in matches]
    assert "T1003.001" in tech_ids


def test_verdict_scoring():
    verdict = compute_verdict(
        static_analysis={"yara_matches": ["RULE_A"], "packed_suspected": True},
        attck_techniques=[{"confidence": "high"}, {"confidence": "high"}, {"confidence": "high"}],
        network_iocs={"domains": ["evil.com"], "ips": ["1.2.3.4"]},
        suricata_alerts=[{"severity": 1}],
    )

    assert verdict["score"] >= 70
    assert verdict["label"] == "malicious"


def test_text_file_is_not_detonatable_and_benign():
    from sandframe.analysis.file_type import detect_file_type, is_detonatable
    from sandframe.reporting.scorer import compute_verdict

    # Sample markdown file with security terminology and code blocks
    content = b"# Walkthrough\nDiscussing powershell -enc and mimikatz.exe in documentation.\n"
    with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)

    try:
        ftype, os_hint = detect_file_type(tmp_path)
        assert ftype == "text"
        assert not is_detonatable(ftype, tmp_path)

        verdict = compute_verdict(
            static_analysis={"file_type": ftype, "yara_matches": [], "packed_suspected": False},
            attck_techniques=[],
            network_iocs={"domains": [], "ips": []},
            suricata_alerts=[],
        )
        assert verdict["score"] == 0
        assert verdict["label"] == "benign"
    finally:
        tmp_path.unlink()


def test_ssdeep_computation():
    content = b"This is a sample document used to verify SSDEEP CTPH piecewise fuzzy hashing.\n" * 20
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)

    try:
        hashes = compute_hashes(tmp_path)
        assert "ssdeep" in hashes
        assert hashes["ssdeep"] is not None
        parts = hashes["ssdeep"].split(":")
        assert len(parts) == 3
        assert parts[0].isdigit()
    finally:
        tmp_path.unlink()

