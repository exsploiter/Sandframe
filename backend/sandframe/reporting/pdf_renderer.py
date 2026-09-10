"""PDF report renderer — HTML template → PDF via WeasyPrint or fallback to HTML."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from sandframe.config import REPORT_TEMPLATES_DIR

_env: Environment | None = None


def _get_env() -> Environment:
    global _env
    if _env is None:
        template_dir = REPORT_TEMPLATES_DIR
        template_dir.mkdir(parents=True, exist_ok=True)
        _ensure_template_exists(template_dir)
        _env = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html"]),
        )
    return _env


def render_html(report: dict[str, Any]) -> str:
    """Render a report dict to an HTML string."""
    env = _get_env()
    template = env.get_template("report.html")
    return template.render(report=report)


def render_pdf(report: dict[str, Any], output_path: Path) -> Path:
    """Render report to PDF. Falls back to HTML if WeasyPrint unavailable."""
    html_content = render_html(report)

    try:
        from weasyprint import HTML
        HTML(string=html_content).write_pdf(str(output_path))
        return output_path
    except ImportError:
        # Fallback: save as HTML
        html_path = output_path.with_suffix(".html")
        html_path.write_text(html_content, encoding="utf-8")
        return html_path


def _ensure_template_exists(template_dir: Path):
    """Create the default report template if it doesn't exist."""
    template_path = template_dir / "report.html"
    if template_path.exists():
        return

    template_path.write_text("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sandframe Analysis Report — {{ report.sample.sha256[:16] }}…</title>
<style>
  :root { --bg: #0f1117; --surface: #1a1d27; --accent: #6366f1; --danger: #ef4444; --warn: #f59e0b; --ok: #22c55e; --text: #e2e8f0; --dim: #94a3b8; }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Inter', 'Segoe UI', sans-serif; background: var(--bg); color: var(--text); padding: 40px; line-height: 1.6; }
  h1 { font-size: 24px; margin-bottom: 8px; color: var(--accent); }
  h2 { font-size: 18px; margin: 24px 0 12px; padding-bottom: 6px; border-bottom: 1px solid #2d3148; }
  h3 { font-size: 15px; margin: 16px 0 8px; color: var(--dim); }
  .container { max-width: 900px; margin: 0 auto; }
  .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 32px; padding-bottom: 16px; border-bottom: 2px solid var(--accent); }
  .verdict { display: inline-block; padding: 6px 20px; border-radius: 20px; font-weight: 700; font-size: 14px; }
  .verdict-malicious { background: var(--danger); color: #fff; }
  .verdict-suspicious { background: var(--warn); color: #000; }
  .verdict-benign { background: var(--ok); color: #000; }
  .score { font-size: 48px; font-weight: 800; color: var(--accent); }
  .card { background: var(--surface); border-radius: 12px; padding: 20px; margin-bottom: 16px; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; }
  .meta-item { padding: 8px 0; }
  .meta-label { font-size: 11px; text-transform: uppercase; color: var(--dim); letter-spacing: 1px; }
  .meta-value { font-family: 'Fira Code', monospace; font-size: 13px; word-break: break-all; }
  table { width: 100%; border-collapse: collapse; margin: 8px 0; }
  th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid #2d3148; font-size: 13px; }
  th { color: var(--dim); font-size: 11px; text-transform: uppercase; }
  .technique-badge { display: inline-block; padding: 2px 10px; border-radius: 10px; font-size: 12px; font-weight: 600; margin: 2px; }
  .conf-high { background: rgba(239,68,68,0.2); color: #f87171; }
  .conf-medium { background: rgba(245,158,11,0.2); color: #fbbf24; }
  .conf-low { background: rgba(148,163,184,0.2); color: var(--dim); }
  .ioc { font-family: 'Fira Code', monospace; font-size: 12px; padding: 4px 8px; background: rgba(99,102,241,0.1); border-radius: 4px; display: inline-block; margin: 2px; }
  @media print { body { background: #fff; color: #000; } .card { border: 1px solid #ddd; } }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1 style="text-transform: uppercase; font-weight: 800; letter-spacing: -0.5px;">SANDFRAME MALWARE ANALYSIS REPORT</h1>
      <p style="color: var(--dim);">Report Ref ID: {{ report.report_id }}</p>
    </div>
    <div style="text-align: right;">
      <div class="score">{{ report.verdict.score }}</div>
      <span class="verdict verdict-{{ report.verdict.label }}">{{ report.verdict.label | upper }}</span>
    </div>
  </div>

  <h2>Sample Information</h2>
  <div class="card">
    <div class="meta-grid">
      <div class="meta-item"><div class="meta-label">SHA-256</div><div class="meta-value">{{ report.sample.sha256 }}</div></div>
      <div class="meta-item"><div class="meta-label">File Type</div><div class="meta-value">{{ report.sample.file_type }}</div></div>
      <div class="meta-item"><div class="meta-label">MD5</div><div class="meta-value">{{ report.sample.md5 }}</div></div>
      <div class="meta-item"><div class="meta-label">Size</div><div class="meta-value">{{ report.sample.size_bytes }} bytes</div></div>
      <div class="meta-item"><div class="meta-label">SHA-1</div><div class="meta-value">{{ report.sample.sha1 }}</div></div>
      <div class="meta-item"><div class="meta-label">Submitted</div><div class="meta-value">{{ report.sample.submitted_at }}</div></div>
    </div>
  </div>

  <h2>Static Analysis</h2>
  <div class="card">
    <div class="meta-grid">
      <div class="meta-item"><div class="meta-label">Entropy</div><div class="meta-value">{{ report.static_analysis.entropy }} {% if report.static_analysis.packed_suspected %}<span class="technique-badge conf-high">[LIKELY PACKED]</span>{% endif %}</div></div>
      <div class="meta-item"><div class="meta-label">YARA Matches</div><div class="meta-value">{{ report.static_analysis.yara_matches | length }} rule(s)</div></div>
    </div>
    {% if report.static_analysis.yara_matches %}
    <h3>YARA Rules Matched</h3>
    {% for rule in report.static_analysis.yara_matches %}<span class="ioc">{{ rule }}</span>{% endfor %}
    {% endif %}
  </div>

  <h2>ATT&CK Techniques ({{ report.attck_techniques | length }})</h2>
  <div class="card">
    {% if report.attck_techniques %}
    <table>
      <tr><th>Technique</th><th>Name</th><th>Confidence</th></tr>
      {% for tech in report.attck_techniques %}
      <tr>
        <td><strong>{{ tech.technique_id }}</strong></td>
        <td>{{ tech.name }}</td>
        <td><span class="technique-badge conf-{{ tech.confidence }}">{{ tech.confidence }}</span></td>
      </tr>
      {% endfor %}
    </table>
    {% else %}
    <p style="color: var(--dim);">No ATT&CK techniques detected.</p>
    {% endif %}
  </div>

  <h2>Verdict Breakdown</h2>
  <div class="card">
    <table>
      <tr><th>Component</th><th>Score</th></tr>
      {% for key, val in report.verdict.scoring_breakdown.items() %}
      <tr><td>{{ key | capitalize }}</td><td>{{ val }}</td></tr>
      {% endfor %}
    </table>
  </div>

  <h2>Indicators of Compromise</h2>
  <div class="card">
    {% if report.iocs.domains %}<h3>Domains</h3>{% for d in report.iocs.domains %}<span class="ioc">{{ d }}</span>{% endfor %}{% endif %}
    {% if report.iocs.ips %}<h3>IP Addresses</h3>{% for ip in report.iocs.ips %}<span class="ioc">{{ ip }}</span>{% endfor %}{% endif %}
    {% if report.iocs.urls %}<h3>URLs</h3>{% for u in report.iocs.urls %}<span class="ioc">{{ u }}</span>{% endfor %}{% endif %}
    {% if report.iocs.dropped_file_hashes %}<h3>Dropped Files</h3>{% for f in report.iocs.dropped_file_hashes %}<span class="ioc">{{ f }}</span>{% endfor %}{% endif %}
  </div>

  <h2>Network Alerts ({{ report.network.suricata_alerts | length }})</h2>
  <div class="card">
    {% if report.network.suricata_alerts %}
    <table>
      <tr><th>Signature</th><th>Severity</th><th>Destination</th></tr>
      {% for alert in report.network.suricata_alerts %}
      <tr>
        <td>{{ alert.signature }}</td>
        <td>{{ alert.severity }}</td>
        <td>{{ alert.dest_ip }}:{{ alert.dest_port }}</td>
      </tr>
      {% endfor %}
    </table>
    {% else %}
    <p style="color: var(--dim);">No network alerts.</p>
    {% endif %}
  </div>

  <h2>Behavioral Timeline ({{ report.timeline | length }} events)</h2>
  <div class="card">
    <table>
      <tr><th>Time</th><th>Type</th><th>Process</th><th>Detail</th></tr>
      {% for evt in report.timeline[:50] %}
      <tr>
        <td style="font-size:11px;white-space:nowrap;">{{ evt.timestamp[:19] }}</td>
        <td>{{ evt.event_type }}</td>
        <td>{{ evt.process.name if evt.process else '' }}</td>
        <td style="font-size:12px;max-width:300px;overflow:hidden;text-overflow:ellipsis;">{{ evt.detail | string | truncate(80) }}</td>
      </tr>
      {% endfor %}
    </table>
  </div>

  <div style="margin-top: 40px; padding-top: 16px; border-top: 1px solid #2d3148; color: var(--dim); font-size: 12px; text-align: center;">
    Generated by Sandframe • {{ report.job.completed_at }}
  </div>
</div>
</body>
</html>""", encoding="utf-8")
