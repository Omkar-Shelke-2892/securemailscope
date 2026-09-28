"""Build the HTML source used by both the HTML and PDF report exports."""

from collections import Counter
from datetime import date, datetime
from jinja2 import Template

from app.core.models import AnalysisResult


RISK_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
EMAIL_PROTOCOLS = {"SMTP", "IMAP", "POP3"}
DEPRECATED_TLS = {"TLS 1.0", "TLS 1.1"}
MODERN_TLS = {"TLS 1.2", "TLS 1.3"}


def _cert_status(certificate) -> str:
    if not certificate:
        return "Not observed"
    if certificate.parse_error:
        return "Parse failed"
    if not certificate.valid_to:
        return "Expiry not available"
    try:
        expiry = datetime.strptime(certificate.valid_to, "%Y-%m-%d").date()
    except ValueError:
        return "Expiry not available"
    if expiry < date.today():
        return "Expired"
    return "Not expired; trust not verified"


def _session_view(session) -> dict:
    tls = session.tls
    cert = session.certificate
    return {
        "session_id": session.session_id,
        "protocol": session.protocol,
        "src": f"{session.src_ip}:{session.src_port}",
        "dst": f"{session.dst_ip}:{session.dst_port}",
        "starttls": "Yes" if session.starttls else "No",
        "tls_version": tls.version if tls else "Not observed",
        "cipher_suite": tls.cipher_suite if tls else "Not observed",
        "key_exchange": tls.key_exchange if tls else "Not observed",
        "forward_secrecy": ("Yes" if tls.forward_secrecy else "No") if tls else "Not assessed",
        "cert_status": _cert_status(cert),
        "cert_subject": cert.subject if cert and not cert.parse_error else "Not observed" if not cert else "Unavailable (parse failed)",
        "cert_issuer": cert.issuer if cert and not cert.parse_error else "Not observed" if not cert else "Unavailable (parse failed)",
        "cert_expiry": cert.valid_to if cert and not cert.parse_error and cert.valid_to else "Not observed" if not cert else "Unavailable",
        "risk_level": session.risk_level.upper(),
        "anomaly_score": f"{session.anomaly_score:.2f}",
    }


def _status(label: str, detail: str) -> dict:
    return {"label": label, "detail": detail}


def _report_context(result: AnalysisResult) -> dict:
    sessions = [_session_view(session) for session in result.sessions]
    mail_sessions = [s for s in result.sessions if s.protocol.upper() in EMAIL_PROTOCOLS]
    versions = [s.tls.version for s in result.sessions if s.tls and s.tls.version]
    findings = list(result.findings)
    anomalies = list(result.anomalies)

    present_protocols = [
        (name, getattr(result.summary, name.lower()))
        for name in ("SMTP", "IMAP", "POP3")
        if getattr(result.summary, name.lower())
    ]
    protocol_summary = ", ".join(f"{name} ({count})" for name, count in present_protocols) or "No supported email protocol observed"
    starttls_yes = sum(1 for s in mail_sessions if s.starttls)
    starttls_no = len(mail_sessions) - starttls_yes
    starttls_summary = (
        f"{starttls_yes} of {len(mail_sessions)} email session(s) observed with STARTTLS/TLS"
        if mail_sessions else "Not assessed; no email sessions were identified"
    )
    tls_summary = ", ".join(f"{version} ({count})" for version, count in sorted(Counter(versions).items())) or "No TLS version observed"

    risk_level = "NOT ASSESSED"
    if result.sessions:
        risk_level = next((level for level in RISK_ORDER if any(s.risk_level.upper() == level for s in result.sessions)), "LOW")

    mail_tls_versions = [s.tls.version for s in mail_sessions if s.tls]
    if not mail_sessions:
        starttls_control = _status("NOT ASSESSED", "No supported email sessions were available to evaluate.")
    elif starttls_no:
        starttls_control = _status("FINDING", f"STARTTLS/TLS was not observed for {starttls_no} of {len(mail_sessions)} email session(s).")
    else:
        starttls_control = _status("PASS", f"STARTTLS/TLS was observed for all {len(mail_sessions)} email session(s).")

    deprecated = [v for v in mail_tls_versions if v in DEPRECATED_TLS]
    assessed_versions = [v for v in mail_tls_versions if v in MODERN_TLS | DEPRECATED_TLS]
    if deprecated:
        tls_control = _status("FINDING", "Deprecated TLS observed: " + ", ".join(sorted(set(deprecated))) + ".")
    elif assessed_versions:
        tls_control = _status("PASS", "No TLS 1.0 or TLS 1.1 negotiation was observed.")
    else:
        tls_control = _status("NOT ASSESSED", "No supported TLS version was available for assessment.")

    observed_certs = [s.certificate for s in result.sessions if s.certificate]
    certificate_findings = [f for f in findings if f.id.startswith("CERT-")]
    certificate_issues = any(c.parse_error or c.is_expired for c in observed_certs) or bool(certificate_findings)
    if not observed_certs:
        cert_control = _status("NOT ASSESSED", "No certificate was observed in the available capture evidence.")
    elif certificate_issues:
        cert_control = _status("FINDING", "Certificate issues were reported by the current checks; see findings and session evidence.")
    else:
        cert_control = _status("PASS", "No parse failure or expiry was detected; chain trust is not verified by this assessment.")

    if result.anomaly_method.lower() == "none":
        anomaly_control = _status("NOT ASSESSED", "The analysis did not report an active anomaly detection method.")
    elif anomalies:
        anomaly_control = _status("FINDING", f"{len(anomalies)} anomaly indicator(s) were reported by {result.anomaly_method}.")
    else:
        anomaly_control = _status("PASS", f"No anomaly indicators were reported by {result.anomaly_method}.")

    finding_control = (
        _status("FINDING", f"{len(findings)} rule-generated finding(s) were reported.")
        if findings else _status("PASS", "No security findings were detected by the current assessment rules.")
    )
    controls = [
        ("SMTP / email encryption", starttls_control),
        ("TLS version", tls_control),
        ("Certificate evidence", cert_control),
        ("Anomaly detection", anomaly_control),
        ("Security findings", finding_control),
    ]

    recommendations = []
    seen_recommendations = set()
    for finding in findings:
        recommendation = finding.recommendation.strip()
        if recommendation and recommendation not in seen_recommendations:
            recommendations.append({"text": recommendation, "source": finding.id})
            seen_recommendations.add(recommendation)
    if not findings:
        if result.sessions:
            recommendations.append({"text": "For broader validation, capture complete TLS handshakes and analyze additional representative email sessions.", "source": "Validation guidance"})
        else:
            recommendations.append({"text": "Capture representative SMTP, IMAP, or POP3 traffic, including complete TLS handshakes, to enable an assessment.", "source": "Validation guidance"})

    if findings:
        conclusion = f"The current assessment rules reported {len(findings)} security finding(s) across {len(result.sessions)} analyzed session(s). Review the finding details and recommended actions in this report."
    elif result.sessions:
        conclusion = f"No security findings were detected by the current assessment rules across {len(result.sessions)} analyzed session(s). This conclusion is limited to the evidence present in the uploaded capture."
    else:
        conclusion = "No relevant sessions were available for assessment, so the capture does not support a security conclusion."
    if anomalies:
        conclusion += f" The anomaly model separately reported {len(anomalies)} anomaly indicator(s)."

    return {
        "sessions": sessions,
        "findings": findings,
        "anomalies": anomalies,
        "protocol_summary": protocol_summary,
        "starttls_summary": starttls_summary,
        "tls_summary": tls_summary,
        "risk_level": risk_level,
        "controls": controls,
        "recommendations": recommendations,
        "conclusion": conclusion,
        "generated_at": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z"),
    }


_TEMPLATE = Template(r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecureMailScope | Assessment {{ result.analysis_id }}</title>
<style>
  :root { color-scheme: light; --ink:#182633; --muted:#536474; --line:#d5dee5; --soft:#f3f6f8; --blue:#235b7d; --green:#17643d; --amber:#8a5900; --red:#9a3035; }
  * { box-sizing:border-box; }
  body { margin:0; background:#e9eef2; color:var(--ink); font:13px/1.5 Arial,Helvetica,sans-serif; }
  main { width:min(100% - 40px, 960px); margin:28px auto; padding:42px 50px; background:#fff; box-shadow:0 2px 12px #18263318; }
  h1,h2,h3,p { margin-top:0; }
  h1 { margin:3px 0 5px; font-size:27px; line-height:1.2; }
  h2 { margin:0; font-size:17px; }
  h3 { margin:0 0 6px; font-size:13px; }
  .identity { padding-bottom:17px; border-bottom:2px solid var(--blue); }
  .brand { margin:0; color:var(--blue); font-size:11px; font-weight:700; letter-spacing:.13em; text-transform:uppercase; }
  .subtitle { margin:0; color:var(--muted); font-size:17px; font-weight:600; }
  .metadata { display:flex; flex-wrap:wrap; gap:5px 20px; margin-top:13px; color:var(--muted); font-size:11px; }
  section { margin-top:23px; }
  .section-head { display:flex; align-items:baseline; justify-content:space-between; gap:12px; margin-bottom:9px; padding-bottom:6px; border-bottom:1px solid var(--line); }
  .section-note { color:var(--muted); font-size:10px; }
  .summary-grid { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:8px; }
  .summary-item { padding:9px 11px; border:1px solid var(--line); border-radius:3px; }
  .summary-item span { display:block; color:var(--muted); font-size:10px; }
  .summary-item strong { display:block; margin-top:3px; font-size:13px; overflow-wrap:anywhere; }
  .status-card { display:grid; grid-template-columns:1.1fr repeat(3,minmax(0,1fr)); border:1px solid var(--line); border-left:4px solid var(--blue); }
  .status-metric { padding:12px; border-right:1px solid var(--line); }
  .status-metric:last-child { border-right:0; }
  .status-metric span { display:block; color:var(--muted); font-size:10px; }
  .status-metric strong { display:block; margin-top:4px; font-size:17px; }
  .risk-label { color:var(--blue); }
  .protocol-line { margin-top:9px; padding:8px 10px; background:var(--soft); }
  .protocol-line strong { margin-right:5px; }
  .status { display:inline-block; min-width:77px; padding:2px 6px; border:1px solid currentColor; border-radius:2px; font-size:9px; font-weight:700; text-align:center; letter-spacing:.04em; }
  .PASS { color:var(--green); background:#f2f8f4; }
  .FINDING { color:var(--red); background:#fff5f5; }
  .NOT-ASSESSED { color:var(--muted); background:#f4f6f7; }
  .finding { padding:10px 0; border-bottom:1px solid var(--line); break-inside:avoid; }
  .finding:last-child { border-bottom:0; }
  .finding-title { display:flex; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:4px; }
  .severity { display:inline-block; padding:2px 7px; border:1px solid var(--line); border-radius:2px; font-size:9px; font-weight:700; }
  .CRITICAL { color:var(--red); background:#fff5f5; }
  .HIGH { color:#914811; background:#fff7ef; }
  .MEDIUM { color:#765900; background:#fffdf0; }
  .LOW { color:var(--green); background:#f2f8f4; }
  .finding-id,.muted { color:var(--muted); font-size:10px; }
  .finding p { margin:5px 0 0; }
  .recommendation { margin-top:5px; padding:6px 9px; background:var(--soft); }
  .recommendation b { margin-right:4px; }
  .empty { padding:10px; border:1px solid var(--line); background:#fafbfc; }
  table { width:100%; border-collapse:collapse; table-layout:fixed; font-size:9px; }
  th,td { padding:6px 5px; border:1px solid var(--line); text-align:left; vertical-align:top; overflow-wrap:anywhere; }
  th { background:#f0f4f6; font-size:8px; font-weight:700; }
  tr { break-inside:avoid; }
  .session-table th:nth-child(1) { width:6%; } .session-table th:nth-child(2) { width:8%; }
  .session-table th:nth-child(3),.session-table th:nth-child(4) { width:14%; }
  .session-table th:nth-child(5) { width:8%; } .session-table th:nth-child(6) { width:9%; }
  .session-table th:nth-child(7) { width:17%; } .session-table th:nth-child(8) { width:9%; } .session-table th:nth-child(9) { width:15%; }
  .evidence-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:8px; }
  .evidence { padding:8px 10px; border:1px solid var(--line); break-inside:avoid; }
  .evidence dl { display:grid; grid-template-columns:105px minmax(0,1fr); gap:3px 8px; margin:0; font-size:10px; }
  .evidence dt { color:var(--muted); } .evidence dd { margin:0; overflow-wrap:anywhere; }
  .risk-note,.method,.limitation { color:var(--muted); font-size:10px; }
  .risk-note { margin:8px 0 0; }
  .method-list { margin:0; padding-left:18px; color:var(--muted); font-size:10px; }
  .recommendation-list { margin:0; padding-left:18px; }
  .recommendation-list li { margin:0 0 5px; }
  .final { padding:11px 13px; border-left:3px solid var(--blue); background:#f3f7f9; }
  .final p { margin:0; }
  .limitations { margin:0; padding-left:18px; color:var(--muted); font-size:10px; }
  footer { margin-top:23px; padding-top:8px; border-top:1px solid var(--line); color:var(--muted); font-size:9px; }
  @media(max-width:650px) { main { width:100%; margin:0; padding:24px 16px; } .summary-grid { grid-template-columns:repeat(2,minmax(0,1fr)); } .status-card { grid-template-columns:repeat(2,minmax(0,1fr)); } .status-metric:nth-child(2) { border-right:0; } .evidence-grid { grid-template-columns:1fr; } .table-wrap { overflow-x:auto; } table { min-width:850px; } }
  @page { size:A4; margin:15mm 13mm 17mm; @bottom-left { content:"SecureMailScope | Analysis {{ result.analysis_id }}"; color:#536474; font:8pt Arial,sans-serif; } @bottom-right { content:"Page " counter(page) " of " counter(pages); color:#536474; font:8pt Arial,sans-serif; } }
  @media print { body { background:#fff; font-size:10pt; } main { width:auto; margin:0; padding:0; box-shadow:none; } section { margin-top:17px; } .session-table { font-size:7.5px; } .session-table th,.session-table td { padding:4px 3px; } .status,.severity { print-color-adjust:exact; } th,.protocol-line,.recommendation,.final { print-color-adjust:exact; } }
</style>
</head>
<body>
<main>
  <header class="identity">
    <p class="brand">SecureMailScope</p>
    <h1>Secure Email Communication Security Assessment</h1>
    <div class="metadata"><span><b>Analysis ID:</b> {{ result.analysis_id }}</span><span><b>Generated:</b> {{ generated_at }}</span></div>
  </header>

  {% if result.warnings %}<section class="empty"><b>Analysis notes</b>{% for warning in result.warnings %}<div>{{ warning }}</div>{% endfor %}</section>{% endif %}

  <section>
    <div class="section-head"><h2>1. Executive summary</h2></div>
    <div class="summary-grid">
      <div class="summary-item"><span>Sessions analyzed</span><strong>{{ result.summary.sessions }}</strong></div>
      <div class="summary-item"><span>Protocol(s)</span><strong>{{ protocol_summary }}</strong></div>
      <div class="summary-item"><span>STARTTLS status</span><strong>{{ starttls_summary }}</strong></div>
      <div class="summary-item"><span>TLS version(s)</span><strong>{{ tls_summary }}</strong></div>
      <div class="summary-item"><span>Rule-generated findings</span><strong>{{ findings|length }}</strong></div>
      <div class="summary-item"><span>Anomaly indicators</span><strong>{{ anomalies|length }}</strong></div>
    </div>
  </section>

  <section>
    <div class="section-head"><h2>2. Overall security status</h2><span class="section-note">Risk and score are tool-generated heuristics</span></div>
    <div class="status-card">
      <div class="status-metric"><span>Security score</span><strong>{% if result.summary.security_score is not none %}{{ result.summary.security_score }} / 100{% else %}Not assessed{% endif %}</strong></div>
      <div class="status-metric"><span>Highest session risk</span><strong class="risk-label">{{ risk_level }}</strong></div>
      <div class="status-metric"><span>Security findings</span><strong>{{ findings|length }}</strong></div>
      <div class="status-metric"><span>Anomalies</span><strong>{{ anomalies|length }}</strong></div>
    </div>
    <div class="protocol-line"><strong>Session risk distribution:</strong> Critical {{ result.risk.critical }} &nbsp;|&nbsp; High {{ result.risk.high }} &nbsp;|&nbsp; Medium {{ result.risk.medium }} &nbsp;|&nbsp; Low {{ result.risk.low }} <span class="muted">(session counts; separate from finding count)</span></div>
  </section>

  <section>
    <div class="section-head"><h2>3. Key findings</h2><span class="section-note">Source: actual rule-generated findings</span></div>
    {% for finding in findings %}
    <article class="finding">
      <div class="finding-title"><span class="severity {{ finding.severity }}">{{ finding.severity }}</span><h3>{{ finding.title }}</h3></div>
      <div class="finding-id">{{ finding.id }} | Affected session: {{ finding.affected_session }}</div>
      <p>{{ finding.description }}</p>
      {% if finding.recommendation %}<div class="recommendation"><b>Recommended action:</b>{{ finding.recommendation }}</div>{% endif %}
    </article>
    {% else %}<div class="empty">No security findings were detected by the current assessment rules.</div>{% endfor %}
  </section>

  <section>
    <div class="section-head"><h2>4. Session analysis</h2><span class="section-note">{{ sessions|length }} session(s)</span></div>
    {% if sessions %}<div class="table-wrap"><table class="session-table">
      <thead><tr><th>Session</th><th>Protocol</th><th>Source</th><th>Destination</th><th>STARTTLS</th><th>TLS version</th><th>Certificate</th><th>Risk</th><th>Anomaly score</th></tr></thead>
      <tbody>{% for session in sessions %}<tr><td>{{ session.session_id }}</td><td>{{ session.protocol }}</td><td>{{ session.src }}</td><td>{{ session.dst }}</td><td>{{ session.starttls }}</td><td>{{ session.tls_version }}</td><td>{{ session.cert_status }}</td><td>{{ session.risk_level }}</td><td>{{ session.anomaly_score }}</td></tr>{% endfor %}</tbody>
    </table></div>{% else %}<div class="empty">No sessions were available for analysis.</div>{% endif %}
  </section>

  <section>
    <div class="section-head"><h2>5. Security control assessment</h2><span class="section-note">Status reflects observed evidence and current assessment rules</span></div>
    <table><thead><tr><th style="width:25%">Control</th><th style="width:18%">Status</th><th>Assessment</th></tr></thead><tbody>
      {% for name, control in controls %}<tr><td>{{ name }}</td><td><span class="status {{ control.label|replace(' ', '-') }}">{{ control.label }}</span></td><td>{{ control.detail }}</td></tr>{% endfor %}
    </tbody></table>
  </section>

  <section>
    <div class="section-head"><h2>6. Technical evidence</h2><span class="section-note">Fields below are limited to values present in AnalysisResult</span></div>
    {% if sessions %}<div class="evidence-grid">{% for session in sessions %}<article class="evidence"><h3>Session {{ session.session_id }} | {{ session.protocol }}</h3><dl>
      <dt>Endpoints</dt><dd>{{ session.src }} ? {{ session.dst }}</dd><dt>STARTTLS observed</dt><dd>{{ session.starttls }}</dd>
      <dt>TLS version</dt><dd>{{ session.tls_version }}</dd><dt>Cipher suite</dt><dd>{{ session.cipher_suite }}</dd>
      <dt>Key exchange</dt><dd>{{ session.key_exchange }}</dd><dt>Forward secrecy</dt><dd>{{ session.forward_secrecy }}</dd>
      <dt>Certificate subject</dt><dd>{{ session.cert_subject }}</dd><dt>Certificate issuer</dt><dd>{{ session.cert_issuer }}</dd>
      <dt>Certificate expiry</dt><dd>{{ session.cert_expiry }}</dd><dt>Certificate status</dt><dd>{{ session.cert_status }}</dd>
    </dl></article>{% endfor %}</div>{% else %}<div class="empty">No technical session evidence was available.</div>{% endif %}
  </section>

  <section>
    <div class="section-head"><h2>7. Risk and anomaly analysis</h2></div>
    <p class="risk-note">The highest session risk is <b>{{ risk_level }}</b>. The score {% if result.summary.security_score is not none %}is {{ result.summary.security_score }}/100{% else %}was not calculated{% endif %}. Both are tool-generated, rule-based or heuristic summaries and are not certified security metrics. Anomaly method reported by the analysis: <b>{{ result.anomaly_method }}</b>.</p>
    {% if anomalies %}<table><thead><tr><th style="width:12%">Session</th><th style="width:15%">Score</th><th>Reported reason</th></tr></thead><tbody>{% for anomaly in anomalies %}<tr><td>{{ anomaly.session_id }}</td><td>{{ "%.2f"|format(anomaly.score) }}</td><td>{{ anomaly.reason }}</td></tr>{% endfor %}</tbody></table>{% else %}<p class="muted">No anomaly indicators were reported.</p>{% endif %}
  </section>

  <section>
    <div class="section-head"><h2>8. Recommendations</h2></div>
    <ul class="recommendation-list">{% for recommendation in recommendations %}<li><b>{{ recommendation.source }}:</b> {{ recommendation.text }}</li>{% endfor %}</ul>
  </section>

  <section>
    <div class="section-head"><h2>9. Methodology</h2></div>
    <p class="method">PCAP evidence ? protocol detection ? session reconstruction ? STARTTLS/TLS analysis ? certificate analysis ? security rules ? anomaly and risk assessment ? report generation.</p>
  </section>

  <section>
    <div class="section-head"><h2>10. Limitations</h2></div>
    <ul class="limitations">
      <li>Results depend on the packets and handshake data present in the uploaded PCAP; incomplete captures can limit assessment.</li>
      <li>Risk scores and anomaly indicators are heuristic/tool-generated and are not certified metrics.</li>
      <li>A certificate that was not observed cannot be assessed. An observed, unexpired certificate does not establish chain trust or hostname validity.</li>
      <li>Live monitoring, SIEM integration and a trained machine-learning model are not included in the current implementation.</li>
    </ul>
  </section>

  <section>
    <div class="section-head"><h2>11. Final assessment</h2></div>
    <div class="final"><p>{{ conclusion }}</p></div>
  </section>

  <footer>SecureMailScope | Analysis {{ result.analysis_id }} | Generated {{ generated_at }} | Assessment is limited to the supplied capture and implemented rules.</footer>
</main>
</body>
</html>
""", autoescape=True)


def generate_html_report(result: AnalysisResult) -> str:
    return _TEMPLATE.render(result=result, **_report_context(result))
