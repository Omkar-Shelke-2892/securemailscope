"""
html_report.py — server-rendered HTML report.

Uses jinja2.Template directly (string-based, no FileSystemLoader) so there
are no template file paths to break across Windows/macOS — keeps this in
line with the "no hardcoded paths" requirement in the build plan.

Per-session certificate status is computed here in Python (not in the
template) so date comparison logic lives in one testable place rather
than inline Jinja expressions.
"""

from datetime import datetime, date
from typing import Optional

from jinja2 import Template

from app.core.models import AnalysisResult


def _cert_status(valid_to: Optional[str]) -> str:
    if not valid_to:
        return "—"
    try:
        expiry = datetime.strptime(valid_to, "%Y-%m-%d").date()
    except ValueError:
        return "—"
    return "Expired" if expiry < date.today() else "Valid"


def _session_view(session) -> dict:
    cert = session.certificate
    return {
        "session_id": session.session_id,
        "protocol": session.protocol,
        "src": f"{session.src_ip}:{session.src_port}",
        "dst": f"{session.dst_ip}:{session.dst_port}",
        "starttls": "Yes" if session.starttls else "No",
        "tls_version": session.tls.version if session.tls else "—",
        "cert_status": ("Could not parse" if cert.parse_error else _cert_status(cert.valid_to)) if cert else "Not observed",
        "risk_level": session.risk_level,
        "anomaly_score": f"{session.anomaly_score:.2f}",
    }


_TEMPLATE = Template("""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SecureMailScope Report — {{ result.analysis_id }}</title>
<style>
  :root {
    --bg: #0b0f14; --panel: #121821; --border: #1f2b38;
    --text: #e6edf3; --muted: #8b98a5;
    --critical: #ff4d4f; --high: #ff9f43; --medium: #f5d90a; --low: #2ed573;
    --accent: #4da3ff;
  }
  * { box-sizing: border-box; }
  body {
    background: var(--bg); color: var(--text);
    font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
    margin: 0; padding: 32px;
  }
  h1 { font-size: 22px; margin-bottom: 4px; }
  .subtitle { color: var(--muted); font-size: 13px; margin-bottom: 24px; }
  .grid { display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 28px; }
  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 8px; padding: 16px 20px; min-width: 130px;
  }
  .card .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
  .card .value { font-size: 26px; font-weight: 600; margin-top: 4px; }
  .score { color: var(--accent); }
  section { margin-bottom: 32px; }
  h2 { font-size: 15px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 500; }
  .badge { padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }
  .CRITICAL { background: rgba(255,77,79,0.15); color: var(--critical); }
  .HIGH { background: rgba(255,159,67,0.15); color: var(--high); }
  .MEDIUM { background: rgba(245,217,10,0.15); color: var(--medium); }
  .LOW { background: rgba(46,213,115,0.15); color: var(--low); }
  .warnings { background: rgba(255,159,67,0.08); border: 1px solid var(--high); border-radius: 6px; padding: 12px 16px; margin-bottom: 24px; font-size: 13px; }
  .footnote { color: var(--muted); font-size: 12px; margin-top: 40px; border-top: 1px solid var(--border); padding-top: 16px; }
</style>
</head>
<body>

  <h1>SecureMailScope — Security Assessment Report</h1>
  <div class="subtitle">Analysis ID: {{ result.analysis_id }} &nbsp;&middot;&nbsp; Generated {{ generated_at }}</div>

  {% if result.warnings %}
  <div class="warnings">
    {% for w in result.warnings %}<div>&#9888; {{ w }}</div>{% endfor %}
  </div>
  {% endif %}

  <div class="grid">
    <div class="card"><div class="label">Security Score</div><div class="value score">{% if result.summary.security_score is not none %}{{ result.summary.security_score }}/100{% else %}Not assessed{% endif %}</div></div>
    <div class="card"><div class="label">Sessions</div><div class="value">{{ result.summary.sessions }}</div></div>
    <div class="card"><div class="label">Critical</div><div class="value" style="color:var(--critical)">{{ result.risk.critical }}</div></div>
    <div class="card"><div class="label">High</div><div class="value" style="color:var(--high)">{{ result.risk.high }}</div></div>
    <div class="card"><div class="label">Medium</div><div class="value" style="color:var(--medium)">{{ result.risk.medium }}</div></div>
    <div class="card"><div class="label">Low</div><div class="value" style="color:var(--low)">{{ result.risk.low }}</div></div>
  </div>

  <section>
    <h2>Protocol / TLS / Certificate Breakdown</h2>
    <div class="grid">
      <div class="card"><div class="label">SMTP</div><div class="value">{{ result.summary.smtp }}</div></div>
      <div class="card"><div class="label">IMAP</div><div class="value">{{ result.summary.imap }}</div></div>
      <div class="card"><div class="label">POP3</div><div class="value">{{ result.summary.pop3 }}</div></div>
      <div class="card"><div class="label">TLS 1.3</div><div class="value">{{ result.tls.tls13 }}</div></div>
      <div class="card"><div class="label">TLS 1.2</div><div class="value">{{ result.tls.tls12 }}</div></div>
      <div class="card"><div class="label">TLS 1.1</div><div class="value">{{ result.tls.tls11 }}</div></div>
      <div class="card"><div class="label">TLS 1.0</div><div class="value">{{ result.tls.tls10 }}</div></div>
      <div class="card"><div class="label">Certs Valid</div><div class="value">{{ result.certificates.valid }}</div></div>
      <div class="card"><div class="label">Certs Expired</div><div class="value">{{ result.certificates.expired }}</div></div>
      <div class="card"><div class="label">Certs Invalid</div><div class="value">{{ result.certificates.invalid }}</div></div>
    </div>
  </section>

  <section>
    <h2>Findings ({{ result.findings|length }})</h2>
    <table>
      <thead><tr><th>Severity</th><th>ID</th><th>Title</th><th>Session</th><th>Recommendation</th></tr></thead>
      <tbody>
        {% for f in result.findings %}
        <tr>
          <td><span class="badge {{ f.severity }}">{{ f.severity }}</span></td>
          <td>{{ f.id }}</td>
          <td>{{ f.title }}</td>
          <td>{{ f.affected_session }}</td>
          <td>{{ f.recommendation }}</td>
        </tr>
        {% else %}
        <tr><td colspan="5">No findings — no issues detected.</td></tr>
        {% endfor %}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Sessions ({{ sessions|length }})</h2>
    <table>
      <thead><tr><th>ID</th><th>Protocol</th><th>Src</th><th>Dst</th><th>STARTTLS</th><th>TLS Version</th><th>Cert Status</th><th>Risk</th><th>Anomaly Score</th></tr></thead>
      <tbody>
        {% for s in sessions %}
        <tr>
          <td>{{ s.session_id }}</td>
          <td>{{ s.protocol }}</td>
          <td>{{ s.src }}</td>
          <td>{{ s.dst }}</td>
          <td>{{ s.starttls }}</td>
          <td>{{ s.tls_version }}</td>
          <td>{{ s.cert_status }}</td>
          <td><span class="badge {{ s.risk_level }}">{{ s.risk_level }}</span></td>
          <td>{{ s.anomaly_score }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Anomalies ({{ result.anomalies|length }}) — method: {{ result.anomaly_method }}</h2>
    <table>
      <thead><tr><th>Session</th><th>Score</th><th>Reason</th></tr></thead>
      <tbody>
        {% for a in result.anomalies %}
        <tr><td>{{ a.session_id }}</td><td>{{ "%.2f"|format(a.score) }}</td><td>{{ a.reason }}</td></tr>
        {% else %}
        <tr><td colspan="3">No anomalies above threshold.</td></tr>
        {% endfor %}
      </tbody>
    </table>
  </section>

  <div class="footnote">
    <strong>What's real vs derived vs roadmap:</strong> Protocol detection, TLS/cipher/certificate fields, and STARTTLS status are computed directly from the uploaded capture. Security score, risk levels, and anomaly scores are derived from that data by this tool's rule engine and anomaly model ({{ result.anomaly_method }}) — documented heuristics, not certified metrics. SIEM integration, live monitoring, and a trained ML model are roadmap items, not implemented here.
  </div>

</body>
</html>
""", autoescape=True)


def generate_html_report(result: AnalysisResult) -> str:
    return _TEMPLATE.render(
        result=result,
        sessions=[_session_view(s) for s in result.sessions],
        generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
    )