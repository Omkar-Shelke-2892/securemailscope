from app.core.models import (
    AnalysisResult, Summary, TlsSummary, CertificateSummary, RiskSummary,
    Session, TlsDetail, CertificateDetail, Finding, Anomaly,
)


def get_mock_analysis(analysis_id: str = "abc123") -> AnalysisResult:
    """Static mock matching the locked API contract.
    Replace the internals of this function's caller (see api/analysis.py)
    with real pipeline output as each stage becomes ready.
    """
    return AnalysisResult(
        analysis_id=analysis_id,
        status="success",
        warnings=[],
        summary=Summary(security_score=78, sessions=214, smtp=182, imap=29, pop3=3),
        tls=TlsSummary(tls13=142, tls12=65, tls11=5, tls10=2),
        certificates=CertificateSummary(valid=185, expired=7, invalid=3),
        risk=RiskSummary(critical=3, high=12, medium=31, low=168),
        sessions=[
            Session(
                session_id=17, src_ip="10.0.0.12", src_port=49221,
                dst_ip="10.0.0.20", dst_port=587, protocol="SMTP", starttls=True,
                tls=TlsDetail(version="TLS 1.0", cipher_suite="TLS_RSA_WITH_RC4_128_SHA",
                               key_exchange="RSA", forward_secrecy=False),
                certificate=CertificateDetail(
                    subject="mail.example.com", issuer="Example CA",
                    valid_from="2024-01-01", valid_to="2025-01-01",
                    key_algorithm="RSA", key_size=2048,
                    signature_algorithm="sha256WithRSAEncryption",
                ),
                risk_level="HIGH", anomaly_score=0.82,
            ),
            Session(
                session_id=18, src_ip="10.0.0.13", src_port=49300,
                dst_ip="10.0.0.20", dst_port=143, protocol="IMAP", starttls=True,
                tls=TlsDetail(version="TLS 1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
                               key_exchange="X25519", forward_secrecy=True),
                certificate=CertificateDetail(
                    subject="mail.example.com", issuer="Example CA",
                    valid_from="2024-01-01", valid_to="2026-01-01",
                    key_algorithm="RSA", key_size=2048,
                    signature_algorithm="sha256WithRSAEncryption",
                ),
                risk_level="LOW", anomaly_score=0.05,
            ),
        ],
        findings=[
            Finding(
                id="TLS-001", severity="HIGH",
                title="Deprecated TLS version negotiated",
                description="TLS 1.0 was negotiated on this session.",
                affected_session=17,
                recommendation="Disable TLS 1.0 and TLS 1.1; require TLS 1.2 or higher.",
            ),
            Finding(
                id="TLS-002", severity="HIGH",
                title="Weak cipher suite in use",
                description="RC4 cipher suite was negotiated, which is cryptographically broken.",
                affected_session=17,
                recommendation="Disable RC4 and other weak ciphers on the mail server.",
            ),
        ],
        anomalies=[
            Anomaly(session_id=17, score=0.82,
                    reason="Weak cipher combined with legacy TLS version and short session duration"),
        ],
    )