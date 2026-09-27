from pydantic import BaseModel
from typing import List, Optional


class Summary(BaseModel):
    security_score: int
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
    subject: str
    issuer: str
    valid_from: str
    valid_to: str
    key_algorithm: str
    key_size: int
    signature_algorithm: str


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