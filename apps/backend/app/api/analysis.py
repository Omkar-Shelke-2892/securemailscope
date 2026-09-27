import shutil
import uuid
from pathlib import Path

from fastapi import APIRouter, UploadFile, File, HTTPException

from app.core.models import (
    AnalysisResult, Summary, TlsSummary, CertificateSummary, RiskSummary, Session,
)
from app.analyzer.tshark import run_field_extraction
from app.analyzer.sessions import build_sessions
from app.analyzer.certificates import attach_certificates_to_sessions
from app.analyzer.crypto_rules import generate_findings_for_session, session_risk_level
from app.analyzer.risk import (
    compute_risk_distribution, compute_security_score,
    compute_tls_summary, compute_certificate_summary, compute_protocol_counts,
)

router = APIRouter()

UPLOAD_DIR = Path("/app/uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

# In-memory store: analysis_id -> AnalysisResult. Fine for a 1.5-day
# prototype - do not build a real DB for this.
_RESULTS: dict[str, AnalysisResult] = {}


@router.post("/analyze", response_model=AnalysisResult)
async def analyze_pcap(file: UploadFile = File(...)):
    if not file.filename.endswith((".pcap", ".pcapng")):
        raise HTTPException(status_code=400, detail="File must be a .pcap or .pcapng file")

    analysis_id = str(uuid.uuid4())[:8]
    saved_path = UPLOAD_DIR / f"{analysis_id}_{file.filename}"

    with saved_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)

    warnings: list[str] = []

    try:
        packets = run_field_extraction(str(saved_path))
        sessions = build_sessions(packets)
        sessions = attach_certificates_to_sessions(sessions, str(saved_path))
    except Exception as e:
        # A malformed or unreadable pcap should return a clean, honest
        # response - not a 500 error the frontend can't render.
        return AnalysisResult(
            analysis_id=analysis_id,
            status="error",
            warnings=[f"Could not process this pcap: {e}"],
            summary=Summary(security_score=0, sessions=0, smtp=0, imap=0, pop3=0),
            tls=TlsSummary(tls13=0, tls12=0, tls11=0, tls10=0),
            certificates=CertificateSummary(valid=0, expired=0, invalid=0),
            risk=RiskSummary(critical=0, high=0, medium=0, low=0),
            sessions=[], findings=[], anomalies=[],
        )

    if not sessions:
        warnings.append("No SMTP/IMAP/POP3 or TLS traffic was found in this capture.")

    # Run the rule engine per session, attach risk_level.
    # anomaly_score is a placeholder (0.0) until the ML/heuristic anomaly
    # step is wired in - NOT faked as a real score in the meantime.
    all_findings = []
    for s in sessions:
        f = generate_findings_for_session(s)
        s["risk_level"] = session_risk_level(f)
        s["anomaly_score"] = 0.0
        all_findings.extend(f)

    risk_distribution = compute_risk_distribution(sessions)
    security_score = compute_security_score(risk_distribution, len(sessions))
    tls_summary = compute_tls_summary(sessions)
    cert_summary = compute_certificate_summary(sessions)
    protocol_counts = compute_protocol_counts(sessions)

    result = AnalysisResult(
        analysis_id=analysis_id,
        status="success",
        warnings=warnings,
        summary=Summary(security_score=security_score, sessions=len(sessions), **protocol_counts),
        tls=TlsSummary(**tls_summary),
        certificates=CertificateSummary(**cert_summary),
        risk=RiskSummary(**risk_distribution),
        sessions=[Session(**s) for s in sessions],
        findings=all_findings,
        anomalies=[],  # filled in once the anomaly detector step is built
    )

    _RESULTS[analysis_id] = result
    return result


@router.get("/analysis/{analysis_id}", response_model=AnalysisResult)
async def get_analysis(analysis_id: str):
    result = _RESULTS.get(analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return result