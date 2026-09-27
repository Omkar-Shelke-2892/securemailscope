from typing import List, Optional

from pydantic import BaseModel


class Summary(BaseModel):
    security_score: Optional[int] = None
    sessions: int
    smtp: int
    imap: int
    pop3: int


class TlsSummary(BaseModel):
    tls13: int
    tls12: int
    tls11: int
    tls10: int


class CertificateSummary(BaseModel):
    valid: int
    expired: int
    invalid: int


class RiskSummary(BaseModel):
    critical: int
    high: int
    medium: int
    low: int


class TlsDetail(BaseModel):
    version: str
    cipher_suite: str
    key_exchange: str
    forward_secrecy: bool


class CertificateDetail(BaseModel):
    # All fields except parse_error are Optional: a certificate that failed
    # to parse (truncated/fragmented Certificate message) is still attached
    # to the session so it shows up in the "invalid" bucket instead of
    # silently vanishing - see certificates.py's parse_certificate_der().
    subject: Optional[str] = None
    issuer: Optional[str] = None
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None
    key_algorithm: Optional[str] = None
    key_size: Optional[int] = None
    signature_algorithm: Optional[str] = None
    is_expired: Optional[bool] = None
    days_until_expiry: Optional[int] = None
    is_self_signed: Optional[bool] = None
    parse_error: Optional[str] = None


class Session(BaseModel):
    session_id: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    starttls: bool
    tls: Optional[TlsDetail] = None
    certificate: Optional[CertificateDetail] = None
    risk_level: str
    anomaly_score: float


class Finding(BaseModel):
    id: str
    severity: str
    title: str
    description: str
    affected_session: int
    recommendation: str


class Anomaly(BaseModel):
    session_id: int
    score: float
    reason: str


class AnalysisResult(BaseModel):
    analysis_id: str
    status: str = "success"
    warnings: List[str] = []
    summary: Summary
    tls: TlsSummary
    certificates: CertificateSummary
    risk: RiskSummary
    sessions: List[Session]
    findings: List[Finding]
    anomalies: List[Anomaly]
    anomaly_method: str = "none"