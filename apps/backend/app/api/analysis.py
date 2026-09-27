import shutil
import uuid
from pathlib import Path

from fastapi import APIRouter, UploadFile, File, HTTPException

from app.core.models import (
    AnalysisResult,
    Summary,
    TlsSummary,
    CertificateSummary,
    RiskSummary,
    Session,
)

from app.analyzer.tshark import (
    run_field_extraction,
)

from app.analyzer.sessions import (
    build_sessions,
)

from app.analyzer.certificates import (
    attach_certificates_to_sessions,
)

from app.analyzer.crypto_rules import (
    generate_findings_for_session,
    session_risk_level,
)

from app.analyzer.risk import (
    compute_risk_distribution,
    compute_security_score,
    compute_tls_summary,
    compute_certificate_summary,
    compute_protocol_counts,
)

from app.analyzer.anomaly import (
    run_anomaly_detection,
)


router = APIRouter()


UPLOAD_DIR = Path("/app/uploads")

UPLOAD_DIR.mkdir(
    exist_ok=True
)


# In-memory result store.
# Appropriate for the current prototype.
_RESULTS: dict[str, AnalysisResult] = {}


@router.post(
    "/analyze",
    response_model=AnalysisResult,
)
async def analyze_pcap(
    file: UploadFile = File(...),
):

    # ---------------------------------------------------------
    # Validate extension
    # ---------------------------------------------------------

    filename = file.filename or ""

    if not filename.lower().endswith(
        (".pcap", ".pcapng")
    ):

        raise HTTPException(
            status_code=400,
            detail=(
                "File must be a .pcap or .pcapng file"
            ),
        )

    # ---------------------------------------------------------
    # Save uploaded PCAP
    # ---------------------------------------------------------

    analysis_id = str(
        uuid.uuid4()
    )[:8]

    saved_path = (
        UPLOAD_DIR
        / f"{analysis_id}_{filename}"
    )

    with saved_path.open("wb") as output_file:

        shutil.copyfileobj(
            file.file,
            output_file,
        )

    warnings: list[str] = []

    # ---------------------------------------------------------
    # Extract packets / sessions / certificates
    # ---------------------------------------------------------

    try:

        packets = run_field_extraction(
            str(saved_path)
        )

        sessions = build_sessions(
            packets
        )

        sessions = (
            attach_certificates_to_sessions(
                sessions,
                str(saved_path),
            )
        )

    except Exception as e:

        return AnalysisResult(
            analysis_id=analysis_id,

            status="error",

            warnings=[
                f"Could not process this pcap: {e}"
            ],

            summary=Summary(
                security_score=0,
                sessions=0,
                smtp=0,
                imap=0,
                pop3=0,
            ),

            tls=TlsSummary(
                tls13=0,
                tls12=0,
                tls11=0,
                tls10=0,
            ),

            certificates=CertificateSummary(
                valid=0,
                expired=0,
                invalid=0,
            ),

            risk=RiskSummary(
                critical=0,
                high=0,
                medium=0,
                low=0,
            ),

            sessions=[],

            findings=[],

            anomalies=[],

            anomaly_method="none",
        )

    # ---------------------------------------------------------
    # No relevant traffic
    # ---------------------------------------------------------

    if not sessions:

        warnings.append(
            "No SMTP/IMAP/POP3 or TLS traffic "
            "was found in this capture."
        )

    # ---------------------------------------------------------
    # Rule-based findings
    # ---------------------------------------------------------

    all_findings = []

    for session in sessions:

        findings = (
            generate_findings_for_session(
                session
            )
        )

        session["risk_level"] = (
            session_risk_level(
                findings
            )
        )

        all_findings.extend(
            findings
        )

    # ---------------------------------------------------------
    # Anomaly detection
    # ---------------------------------------------------------

    anomaly_result = (
        run_anomaly_detection(
            sessions
        )
    )

    for session in sessions:

        session["anomaly_score"] = (
            anomaly_result
            .scores_by_session_id
            .get(
                session["session_id"],
                0.0,
            )
        )

    # ---------------------------------------------------------
    # Aggregate results
    # ---------------------------------------------------------

    risk_distribution = (
        compute_risk_distribution(
            sessions
        )
    )

    security_score = (
        compute_security_score(
            risk_distribution,
            len(sessions),
        )
    )

    tls_summary = (
        compute_tls_summary(
            sessions
        )
    )

    cert_summary = (
        compute_certificate_summary(
            sessions
        )
    )

    protocol_counts = (
        compute_protocol_counts(
            sessions
        )
    )

    # ---------------------------------------------------------
    # Final response
    # ---------------------------------------------------------

    result = AnalysisResult(

        analysis_id=analysis_id,

        status="success",

        warnings=warnings,

        summary=Summary(
            security_score=security_score,
            sessions=len(sessions),
            **protocol_counts,
        ),

        tls=TlsSummary(
            **tls_summary
        ),

        certificates=CertificateSummary(
            **cert_summary
        ),

        risk=RiskSummary(
            **risk_distribution
        ),

        sessions=[
            Session(**session)
            for session in sessions
        ],

        findings=all_findings,

        anomalies=(
            anomaly_result.anomalies
        ),

        anomaly_method=(
            anomaly_result.method
        ),
    )

    _RESULTS[analysis_id] = result

    return result


@router.get(
    "/analysis/{analysis_id}",
    response_model=AnalysisResult,
)
async def get_analysis(
    analysis_id: str,
):

    result = _RESULTS.get(
        analysis_id
    )

    if result is None:

        raise HTTPException(
            status_code=404,
            detail="Analysis not found",
        )

    return result